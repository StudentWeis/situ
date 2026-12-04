//! Typed value operations on a caller-supplied registry handle. This layer
//! cannot open a hive, grant access, create keys or select a registry view.
//! A privileged caller must separately authenticate and pin its policy key,
//! serialize cooperating writers, and journal the approved intent before dispatch.
use std::io;
use winreg::{RegKey, enums::REG_DWORD};

/// A machine-store handle that cannot be retargeted by a request.
pub struct MachineData(RegKey);

impl MachineData {
    pub fn prepare(&self, edits: Vec<DwordEdit>) -> io::Result<CheckedBatch<'_>> {
        CheckedBatch::prepare(&self.0, edits)
    }
}

/// Only this fixed 64-bit machine key is eligible; no manifest supplies the
/// hive, path, registry view, permissions or creation options. The installed
/// key must have owner BA and a protected DACL granting KA to BA and SY only.
pub fn open_machine_data() -> io::Result<MachineData> {
    use windows_sys::Win32::{
        Storage::FileSystem::READ_CONTROL, System::Registry::REG_OPTION_OPEN_LINK,
    };
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY};
    let flags = READ_CONTROL | KEY_QUERY_VALUE | KEY_WOW64_64KEY;
    let software = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_options_flags(
        "SOFTWARE",
        REG_OPTION_OPEN_LINK,
        flags,
    )?;
    crate::backend::registry_permissions(&software, false)?;
    let leaf = software.open_subkey_with_options_flags(
        "SituManagedData",
        REG_OPTION_OPEN_LINK,
        flags | KEY_SET_VALUE,
    )?;
    crate::backend::registry_permissions(&leaf, true)?;
    Ok(MachineData(leaf))
}

pub struct DwordEdit {
    name: String,
    expected: [u8; 32],
    desired: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    NotCommitted,
    Unknown,
}

/// A checked batch borrows its original key; dispatch cannot change the key,
/// the operation order, or the approved values. Drop it to discard the tail.
pub struct CheckedBatch<'a> {
    key: &'a RegKey,
    pending: std::vec::IntoIter<DwordEdit>,
}

impl<'a> CheckedBatch<'a> {
    pub fn prepare(key: &'a RegKey, edits: Vec<DwordEdit>) -> io::Result<Self> {
        let mut names = std::collections::HashSet::new();
        if !(1..=128).contains(&edits.len())
            || edits
                .iter()
                .any(|e| !names.insert(e.name.to_ascii_lowercase()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid registry batch",
            ));
        }
        for edit in &edits {
            if !edit.check(key)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stale registry preimage",
                ));
            }
        }
        Ok(Self {
            key,
            pending: edits.into_iter(),
        })
    }

    pub fn dispatch_next(&mut self) -> Option<Outcome> {
        let result = self.pending.next()?.dispatch(self.key);
        if result != Outcome::Verified {
            self.pending = Vec::new().into_iter();
        }
        Some(result)
    }
}

/// Matches the store ledger's digest of the typed JSON value (or null for absence).
pub fn value_digest(value: Option<u32>) -> [u8; 32] {
    let typed = value
        .map(|n| serde_json::json!({"type":"reg_dword","value":n}))
        .unwrap_or(serde_json::Value::Null);
    *blake3::hash(typed.to_string().as_bytes()).as_bytes()
}

impl DwordEdit {
    pub fn new(name: &str, expected: Option<u32>, desired: Option<u32>) -> io::Result<Self> {
        Self::from_digest(name, value_digest(expected), desired)
    }
    pub fn from_digest(name: &str, expected: [u8; 32], desired: Option<u32>) -> io::Result<Self> {
        if !(1..=128).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid managed value name",
            ));
        }
        Ok(Self {
            name: name.into(),
            expected,
            desired,
        })
    }

    fn read(&self, key: &RegKey) -> io::Result<Option<u32>> {
        match key.get_raw_value(&self.name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(v) if v.vtype == REG_DWORD && v.bytes.len() == 4 => Ok(Some(u32::from_le_bytes(
                v.bytes.as_ref().try_into().expect("four bytes"),
            ))),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected managed value type",
            )),
        }
    }

    pub fn check(&self, key: &RegKey) -> io::Result<bool> {
        Ok(value_digest(self.read(key)?) == self.expected)
    }

    /// Verify the preimage again immediately before writing. Registry queries
    /// and writes are not one atomic CAS against noncooperating writers.
    pub fn dispatch(&self, key: &RegKey) -> Outcome {
        if !matches!(self.check(key), Ok(true)) {
            return Outcome::NotCommitted;
        }
        if self.expected == value_digest(self.desired) {
            return Outcome::Verified;
        }
        let result = match self.desired {
            Some(value) => key.set_value(&self.name, &value),
            None => key.delete_value(&self.name),
        };
        if result.is_ok() && matches!(self.read(key), Ok(v) if v == self.desired) {
            Outcome::Verified
        } else {
            Outcome::Unknown
        }
    }
}
