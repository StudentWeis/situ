use super::*;
use std::{borrow::Cow, io};
use winreg::{RegKey, RegValue, enums::*};

fn missing<T>(r: io::Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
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
            let mut x = Vec::new();
            if u.is_empty() || u == [0] || u == [0, 0] {
                // Empty REG_MULTI_SZ may be stored as 0, 1, or 2 NUL UTF-16 code units.
            } else {
                let u = u.strip_suffix(&[0, 0]).context("E_STORE_TYPE")?;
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

fn split_hkcu(loc: &str) -> Result<(RegKey, &str)> {
    let (h, k) = loc.split_once('\\').context("E_STORE_PATH")?;
    ensure!(h == "HKCU", "E_STORE_PATH");
    Ok((RegKey::predef(HKEY_CURRENT_USER), k))
}

fn read_value(subkey: Option<&RegKey>, key: &str) -> Result<V> {
    let Some(k) = subkey else {
        return Ok(V::Null);
    };
    missing(k.get_raw_value(key))?
        .map(decode)
        .transpose()
        .map(|v| v.unwrap_or(V::Null))
}

pub(super) fn read_batch(loc: &str, keys: &[&str]) -> Result<Vec<V>> {
    let (root, sub) = split_hkcu(loc)?;
    let handle = missing(root.open_subkey_with_flags(sub, KEY_QUERY_VALUE))?;
    keys.iter()
        .map(|k| read_value(handle.as_ref(), k))
        .collect()
}

pub(super) fn apply_batch(loc: &str, items: &[V]) -> Result<Vec<V>> {
    let (root, sub) = split_hkcu(loc)?;
    let mut replies = Vec::with_capacity(items.len());
    let mut stop = false;
    for item in items {
        let k = key_field("win-reg", item)?;
        let id = &item["op_id"];
        if stop {
            replies.push(json!({"key": k, "op_id": id, "outcome": "not_committed"}));
            continue;
        }
        let current = match missing(root.open_subkey_with_flags(sub, KEY_QUERY_VALUE))
            .and_then(|h| read_value(h.as_ref(), k))
        {
            Ok(v) => v,
            Err(_) => {
                replies.push(json!({"key": k, "op_id": id, "outcome": "not_committed", "code": "E_STORE_READ"}));
                stop = true;
                continue;
            }
        };
        if current != item["expected"] {
            replies.push(
                json!({"key": k, "op_id": id, "outcome": "not_committed", "activation": "active"}),
            );
            stop = true;
            continue;
        }
        let v = &item["value"];
        let write_result: Result<()> = (|| {
            if v.is_null() {
                if let Some(handle) = missing(root.open_subkey_with_flags(sub, KEY_SET_VALUE))? {
                    missing(handle.delete_value(k))?;
                }
            } else {
                let raw = encode(v)?;
                let (handle, _) = root.create_subkey_with_flags(sub, KEY_SET_VALUE)?;
                handle.set_raw_value(k, &raw)?;
            }
            let after = missing(root.open_subkey_with_flags(sub, KEY_QUERY_VALUE))
                .and_then(|h| read_value(h.as_ref(), k))?;
            ensure!(after == *v, "E_STORE_VERIFY");
            Ok(())
        })();
        let outcome = if write_result.is_ok() {
            "committed"
        } else {
            stop = true;
            "unknown"
        };
        replies.push(json!({"key": k, "op_id": id, "outcome": outcome, "activation": "active"}));
    }
    Ok(replies)
}
