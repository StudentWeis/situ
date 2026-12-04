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
fn native(plugin: &str, loc: &str, key: &str, write: Option<&V>) -> Result<V> {
    match plugin {
        #[cfg(target_os = "macos")]
        "macos-defaults" => defaults::access(loc, key, write),
        #[cfg(target_os = "linux")]
        "dconf" => dconf::access(loc, key, write),
        #[cfg(windows)]
        "win-reg" => registry::access(loc, key, write),
        _ => bail!("E_PLUGIN_PLATFORM"),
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
            ensure!(m.is_file() && !m.is_symlink(), "E_ISOLATED_WRITE_ESCAPE");
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(m.file_attributes() & 0x400 == 0, "E_ISOLATED_WRITE_ESCAPE");
            }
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
            let k = field(r, "key")?;
            return Ok(json!([{"kind":"file","path":copy_target(plugin,r,k)?}]));
        }
        if plugin == "macos-defaults" {
            return Ok(
                json!([{"kind":"file","path":Path::new(field(r,"home")?).join("Library/Preferences").join(format!("{loc}.plist"))}]),
            );
        }
        return Ok(json!([{"kind":plugin,"path":loc}]));
    }
    ensure!(matches!(m, "read_batch" | "apply_batch"), "E_PLUGIN_METHOD");
    let items = r["items"].as_array().context("E_PLUGIN_PARAMS: items")?;
    let mut seen = HashSet::new();
    let mut ops = HashSet::new();
    for i in items {
        let k = field(i, "key")?;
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
    let mut replies = Vec::new();
    let mut stop = false;
    for item in items {
        let k = field(item, "key")?;
        let id = &item["op_id"];
        if stop {
            replies.push(json!({"key":k,"op_id":id,"outcome":"not_committed"}));
            continue;
        }
        let copy = if iso {
            copy_path(
                Path::new(field(r, "home")?),
                plugin,
                loc,
                k,
                m == "apply_batch",
            )?
        } else {
            None
        };
        let before = if iso {
            match &copy {
                Some(p) => copy_read(p),
                None => Ok(json!({"value": null})),
            }
        } else {
            native(plugin, loc, k, None).map(|v| json!({"value":v}))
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
            let result = if let Some(p) = copy {
                let b = serde_json::to_vec(&json!({"value":v,"op_id":id}))?;
                situ_pal::publish(&p, &b, p.try_exists()?, None).map_err(Into::into)
            } else {
                native(plugin, loc, k, Some(v)).and_then(|_| {
                    ensure!(native(plugin, loc, k, None)? == *v, "E_STORE_VERIFY");
                    Ok(())
                })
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
