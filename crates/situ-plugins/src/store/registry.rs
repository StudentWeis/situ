use super::*;
use std::{borrow::Cow, io};
use winreg::{RegKey, RegValue, enums::*};
fn missing<T>(r: io::Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => bail!("E_ELEVATION_REQUIRED"),
        Err(e) => Err(e.into()),
    }
}
fn units(b: &[u8]) -> Result<Vec<u16>> {
    ensure!(b.len().is_multiple_of(2), "E_STORE_TYPE");
    Ok(b.as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect())
}
fn decode(v: RegValue) -> Result<V> {
    let b = v.bytes.as_ref();
    let (t, x) = match v.vtype {
        REG_DWORD => ("reg_dword", json!(u32::from_le_bytes(b.try_into()?))),
        REG_QWORD => ("reg_qword", json!(u64::from_le_bytes(b.try_into()?))),
        REG_BINARY => ("reg_binary", json!(b)),
        REG_SZ | REG_EXPAND_SZ => {
            let u = units(b)?;
            let s = u.strip_suffix(&[0]).unwrap_or(&u);
            ensure!(!s.contains(&0), "E_STORE_TYPE");
            (
                if v.vtype == REG_SZ {
                    "string"
                } else {
                    "reg_expand_sz"
                },
                json!(String::from_utf16(s)?),
            )
        }
        REG_MULTI_SZ => {
            let u = units(b)?;
            let u = u.strip_suffix(&[0, 0]).context("E_STORE_TYPE")?;
            let mut x = Vec::new();
            if !u.is_empty() {
                for s in u.split(|c| *c == 0) {
                    ensure!(!s.is_empty(), "E_STORE_TYPE");
                    x.push(String::from_utf16(s)?);
                }
            }
            ("reg_multi_sz", json!(x))
        }
        _ => bail!("E_STORE_TYPE"),
    };
    Ok(json!({"type":t,"value":x}))
}
fn encode(v: &V) -> Result<RegValue<'static>> {
    let x = &v["value"];
    let (t, b) = match field(v, "type")? {
        "reg_dword" => (
            REG_DWORD,
            (u32::try_from(x.as_u64().context("E_STORE_TYPE")?)?)
                .to_le_bytes()
                .to_vec(),
        ),
        "reg_qword" => (
            REG_QWORD,
            x.as_u64().context("E_STORE_TYPE")?.to_le_bytes().to_vec(),
        ),
        "reg_binary" => (REG_BINARY, serde_json::from_value(x.clone())?),
        "string" | "reg_expand_sz" => (
            if v["type"] == "string" {
                REG_SZ
            } else {
                REG_EXPAND_SZ
            },
            x.as_str()
                .context("E_STORE_TYPE")?
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect(),
        ),
        "reg_multi_sz" => {
            let a: Vec<String> = serde_json::from_value(x.clone())?;
            let mut u = Vec::new();
            for s in a {
                u.extend(s.encode_utf16());
                u.push(0);
            }
            if u.is_empty() {
                u.push(0);
            }
            u.push(0);
            (
                REG_MULTI_SZ,
                u.into_iter().flat_map(u16::to_le_bytes).collect(),
            )
        }
        _ => bail!("E_STORE_TYPE"),
    };
    Ok(RegValue {
        bytes: Cow::Owned(b),
        vtype: t,
    })
}
pub(super) fn access(loc: &str, key: &str, v: Option<&V>) -> Result<V> {
    let (h, k) = loc.split_once('\\').context("E_STORE_PATH")?;
    let root = RegKey::predef(match h {
        "HKCU" => HKEY_CURRENT_USER,
        "HKLM" if v.is_none() => HKEY_LOCAL_MACHINE,
        "HKLM" => bail!("E_ELEVATION_REQUIRED"),
        _ => bail!("E_STORE_PATH"),
    });
    match v {
        None => {
            let Some(k) = missing(root.open_subkey_with_flags(k, KEY_QUERY_VALUE))? else {
                return Ok(V::Null);
            };
            missing(k.get_raw_value(key))?
                .map(decode)
                .transpose()
                .map(|v| v.unwrap_or(V::Null))
        }
        Some(V::Null) => {
            if let Some(k) = missing(root.open_subkey_with_flags(k, KEY_SET_VALUE))? {
                missing(k.delete_value(key))?;
            }
            Ok(V::Null)
        }
        Some(v) => {
            let raw = encode(v)?;
            let (k, _) = root.create_subkey_with_flags(k, KEY_SET_VALUE)?;
            k.set_raw_value(key, &raw)?;
            Ok(V::Null)
        }
    }
}
