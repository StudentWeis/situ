use super::*;
use std::{
    collections::HashSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
#[cfg(target_os = "linux")]
mod dconf;
#[cfg(target_os = "macos")]
mod defaults;
#[cfg(windows)]
mod registry;

fn location<'a>(plugin: &str, p: &'a V) -> Result<&'a str> {
    let s = field(
        p,
        if plugin == "macos-defaults" {
            "domain"
        } else {
            "path"
        },
    )?;
    match plugin {
        "macos-defaults" => ensure!(identifier(s), "E_STORE_DOMAIN"),
        "win-reg" => {
            let (h, k) = s.split_once('\\').context("E_STORE_PATH")?;
            ensure!(
                h == "HKCU"
                    && k.split('\\')
                        .all(|c| !c.is_empty() && !matches!(c, "." | "..") && !c.contains('/')),
                "E_STORE_PATH"
            );
        }
        "dconf" => ensure!(
            s.starts_with('/')
                && s.ends_with('/')
                && !s.contains("//")
                && s.split('/').filter(|s| !s.is_empty()).all(identifier),
            "E_STORE_PATH"
        ),
        _ => bail!("E_PLUGIN_UNKNOWN"),
    };
    Ok(s)
}
fn plist_value(v: &V) -> bool {
    match v["type"].as_str() {
        Some("int") => v["value"].is_i64(),
        Some("float") => v["value"].is_f64(),
        Some("bool") => v["value"].is_boolean(),
        Some("string") => v["value"].is_string(),
        Some("data") => v["value"]
            .as_array()
            .is_some_and(|a| a.iter().all(|b| b.as_u64().is_some_and(|n| n <= 255))),
        Some("date") => v["value"].as_str().is_some_and(|s| !s.is_empty()),
        Some("array") => v["value"]
            .as_array()
            .is_some_and(|a| a.iter().all(plist_value)),
        Some("object") => v["value"]
            .as_object()
            .is_some_and(|o| o.values().all(plist_value)),
        _ => false,
    }
}
fn valid(plugin: &str, v: &V) -> bool {
    let x = &v["value"];
    if v.is_null() {
        return true;
    }
    match plugin {
        "macos-defaults" => plist_value(v),
        "dconf" => {
            v["type"] == "gvariant"
                && x["signature"].as_str().is_some_and(|s| !s.is_empty())
                && x["text"].is_string()
        }
        "win-reg" => match v["type"].as_str() {
            Some("reg_dword") => x.as_u64().is_some_and(|n| u32::try_from(n).is_ok()),
            Some("reg_qword") => x.is_u64(),
            Some("string" | "reg_expand_sz") => x.as_str().is_some_and(|s| !s.contains('\0')),
            Some("reg_multi_sz") => x.as_array().is_some_and(|a| {
                a.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|s| !s.is_empty() && !s.contains('\0'))
                })
            }),
            Some("reg_binary") => x
                .as_array()
                .is_some_and(|a| a.iter().all(|v| v.as_u64().is_some_and(|n| n <= 255))),
            _ => false,
        },
        _ => false,
    }
}

fn key_field<'a>(plugin: &str, item: &'a V) -> Result<&'a str> {
    let k = item["key"]
        .as_str()
        .filter(|s| !s.contains('\0') && (plugin == "win-reg" || !s.is_empty()))
        .context("E_STORE_KEY")?;
    Ok(k)
}

fn native_read_batch(plugin: &str, loc: &str, keys: &[&str]) -> Result<Vec<V>> {
    match plugin {
        #[cfg(target_os = "macos")]
        "macos-defaults" => defaults::read_batch(loc, keys),
        #[cfg(target_os = "linux")]
        "dconf" => dconf::read_batch(loc, keys),
        #[cfg(windows)]
        "win-reg" => registry::read_batch(loc, keys),
        _ => {
            let _ = (loc, keys);
            bail!("E_PLUGIN_PLATFORM")
        }
    }
}

fn native_apply_batch(plugin: &str, loc: &str, items: &[V]) -> Result<Vec<V>> {
    match plugin {
        #[cfg(target_os = "macos")]
        "macos-defaults" => defaults::apply_batch(loc, items),
        #[cfg(target_os = "linux")]
        "dconf" => dconf::apply_batch(loc, items),
        #[cfg(windows)]
        "win-reg" => registry::apply_batch(loc, items),
        _ => {
            let _ = (loc, items);
            bail!("E_PLUGIN_PLATFORM")
        }
    }
}

// The isolated backend is a private copy, not a redirected call to a system daemon.
// One native address per file means concurrent changes to unrelated keys are never lost.
pub(super) fn copy_target(plugin: &str, r: &V, k: &str) -> Result<PathBuf> {
    let loc = location(plugin, &r["params"])?;
    let home = Path::new(field(r, "home")?);
    ensure!(home.is_absolute(), "E_ISOLATED_WRITE_ESCAPE");
    Ok(home.join(copy_name(plugin, loc, k)))
}
fn copy_name(plugin: &str, loc: &str, key: &str) -> String {
    let address = if plugin == "win-reg" {
        json!([plugin, loc.to_lowercase(), key.to_lowercase()])
    } else {
        json!([plugin, loc, key])
    };
    format!(
        ".situ-copy-{}.json",
        blake3::hash(address.to_string().as_bytes()).to_hex()
    )
}
fn copy_path(
    home: &Path,
    plugin: &str,
    loc: &str,
    key: &str,
    create: bool,
) -> Result<Option<PathBuf>> {
    ensure!(home.is_absolute(), "E_ISOLATED_WRITE_ESCAPE");
    match fs::symlink_metadata(home) {
        Ok(m) if m.is_dir() => (),
        Ok(_) => bail!("E_ISOLATED_WRITE_ESCAPE"),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            ensure!(situ_pal::entry(home)? == home, "E_ISOLATED_WRITE_ESCAPE");
            fs::create_dir_all(home)?;
        }
        Err(e) => return Err(e.into()),
    }
    let root = home.canonicalize()?;
    let p = root.join(copy_name(plugin, loc, key));
    match fs::symlink_metadata(&p) {
        Ok(m) => {
            ensure!(
                m.is_file() && !situ_pal::is_link_metadata(&m),
                "E_ISOLATED_WRITE_ESCAPE"
            );
            ensure!(situ_pal::file_identity(&p)?.1 == 1, "E_TARGET_HARDLINK");
            ensure!(situ_pal::is_private(&p)?, "E_STORE_COPY_PERMISSIONS");
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    };
    Ok(Some(p))
}
fn copy_read(p: &Path) -> Result<V> {
    match fs::read(p) {
        Ok(b) => {
            let v: V = serde_json::from_slice(&b).context("E_STORE_COPY")?;
            ensure!(
                v.get("value").is_some() && v["op_id"].is_string(),
                "E_STORE_COPY"
            );
            Ok(v)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(json!({"value":null})),
        Err(e) => Err(e.into()),
    }
}
pub(super) fn call(plugin: &str, m: &str, r: &V) -> Result<V> {
    let loc = location(plugin, &r["params"])?;
    let iso = isolated(r)?;
    if m == "watch_targets" {
        if iso {
            let k = key_field(plugin, r)?;
            return Ok(json!([{"kind":"file","path":copy_target(plugin,r,k)?}]));
        }
        if plugin == "macos-defaults" {
            let filename = if loc == "NSGlobalDomain" || loc == ".GlobalPreferences" {
                ".GlobalPreferences.plist".to_owned()
            } else {
                format!("{loc}.plist")
            };
            return Ok(
                json!([{"kind":"file","path":Path::new(field(r,"home")?).join("Library/Preferences").join(filename)}]),
            );
        }
        return Ok(json!([{"kind":plugin,"path":loc}]));
    }
    ensure!(matches!(m, "read_batch" | "apply_batch"), "E_PLUGIN_METHOD");
    let items = r["items"].as_array().context("E_PLUGIN_PARAMS: items")?;
    let mut seen = HashSet::new();
    let mut ops = HashSet::new();
    for i in items {
        let k = key_field(plugin, i)?;
        ensure!(
            k.len() <= 16383
                && (plugin != "dconf" || identifier(k))
                && seen.insert(if plugin == "win-reg" {
                    k.to_lowercase()
                } else {
                    k.into()
                }),
            "E_STORE_KEY"
        );
        if m == "apply_batch" {
            ensure!(
                ops.insert(field(i, "op_id")?)
                    && ["expected", "value"]
                        .iter()
                        .all(|f| i.get(f).is_some_and(|v| valid(plugin, v))),
                "E_STORE_TYPE"
            );
        }
    }
    if !iso {
        if items.is_empty() {
            return Ok(json!({"items":[],"warnings":[]}));
        }
        if m == "read_batch" {
            let keys: Vec<&str> = items
                .iter()
                .map(|i| key_field(plugin, i))
                .collect::<Result<_>>()?;
            let values = native_read_batch(plugin, loc, &keys)?;
            ensure!(values.len() == items.len(), "E_PLUGIN_PROTOCOL");
            let mut replies = Vec::with_capacity(items.len());
            for (item, val) in items.iter().zip(values) {
                ensure!(valid(plugin, &val), "E_STORE_TYPE");
                let k = key_field(plugin, item)?;
                replies.push(json!({
                    "key": k,
                    "value": val,
                    "activation": "active",
                    "op_id": item["op_id"],
                    "outcome": "unknown"
                }));
            }
            return Ok(json!({"items":replies,"warnings":[]}));
        }
        let replies = native_apply_batch(plugin, loc, items)?;
        return Ok(json!({"items":replies,"warnings":[]}));
    }

    let mut replies = Vec::new();
    let mut stop = false;
    for item in items {
        let k = key_field(plugin, item)?;
        let id = &item["op_id"];
        if stop {
            replies.push(json!({"key":k,"op_id":id,"outcome":"not_committed"}));
            continue;
        }
        let copy = copy_path(
            Path::new(field(r, "home")?),
            plugin,
            loc,
            k,
            m == "apply_batch",
        )?;
        let before = match &copy {
            Some(p) => copy_read(p),
            None => Ok(json!({"value": null})),
        };
        let before = match before {
            Ok(v) => v,
            Err(_) if m == "apply_batch" => {
                replies.push(
                    json!({"key":k,"op_id":id,"outcome":"not_committed","code":"E_STORE_READ"}),
                );
                stop = true;
                continue;
            }
            Err(e) => return Err(e),
        };
        ensure!(valid(plugin, &before["value"]), "E_STORE_TYPE");
        if m == "read_batch" {
            let outcome = if !id.is_null() && id == &before["op_id"] {
                "committed"
            } else {
                "unknown"
            };
            replies.push(json!({"key":k,"value":before["value"],"activation":"active","op_id":id,"outcome":outcome}));
            continue;
        }
        let v = &item["value"];
        let outcome = if before["value"] != item["expected"] {
            "not_committed"
        } else {
            let result: Result<()> = if let Some(p) = copy {
                let b = serde_json::to_vec(&json!({"value":v,"op_id":id}))?;
                situ_pal::publish_private(&p, &b, p.try_exists()?).map_err(Into::into)
            } else {
                unreachable!()
            };
            if result.is_ok() {
                "committed"
            } else {
                "unknown"
            }
        };
        stop = outcome != "committed";
        replies.push(json!({"key":k,"op_id":id,"outcome":outcome,"activation":"active"}));
    }
    Ok(json!({"items":replies,"warnings":[]}))
}
