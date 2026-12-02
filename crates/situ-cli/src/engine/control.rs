use super::*;
use std::fs::Permissions;

pub(super) fn requested_mode(r: &Resource, p: &Path) -> R<Option<u32>> {
    let mode = r
        .mode
        .as_ref()
        .map(|s| {
            u32::from_str_radix(s, 8)
                .ok()
                .filter(|n| *n <= 0o777)
                .ok_or_else(|| err("E_FILE_MODE", p))
        })
        .transpose()?;
    if r.private && mode.is_some_and(|n| n != 0o600)
        || r.kind == Kind::Link && (mode.is_some() || r.private || r.backup)
    {
        return Err(err("E_FILE_MODE", p));
    }
    Ok(if r.private { Some(0o600) } else { mode })
}
pub(super) fn local_mode(p: &Path, mode: Option<u32>) -> R<Option<u32>> {
    if mode.is_none() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Some(m) = metadata(p)? else {
            return Ok(None);
        };
        if mode == Some(0o600) && !disk(situ_pal::is_private(p), p)? {
            return Ok(Some(m.permissions().mode() & 0o7777 | 0o10000));
        }
        Ok(Some(m.permissions().mode() & 0o7777))
    }
    #[cfg(not(unix))]
    {
        if mode != Some(0o600) {
            return Err(err("E_NATIVE_PERMISSIONS", p));
        }
        if metadata(p)?.is_none() {
            return Ok(None);
        }
        Ok(Some(if disk(situ_pal::is_private(p), p)? {
            0o600
        } else {
            0o644
        }))
    }
}
pub(super) fn permissions(mode: Option<u32>, old: Option<fs::Metadata>) -> Option<Permissions> {
    #[cfg(unix)]
    if let Some(n) = mode {
        use std::os::unix::fs::PermissionsExt;
        return Some(Permissions::from_mode(n));
    }
    #[cfg(not(unix))]
    let _ = mode;
    old.map(|m| m.permissions())
}
pub(super) fn backup(env: &Env, r: &Row, run: &mut Option<PathBuf>) -> R<PathBuf> {
    let bytes = disk(fs::read(&r.target), &r.target)?;
    if Some(digest(&bytes)) != r.local {
        return Err(err("E_TARGET_CHANGED", &r.target));
    }
    let dir = env.state.join("backups");
    directory(&dir, true)?;
    if run.is_none() {
        let tmp = disk(
            tempfile::Builder::new().prefix("run-").tempdir_in(&dir),
            &dir,
        )?;
        *run = Some(tmp.keep());
        disk(situ_pal::sync_parent(&dir), &dir)?;
    }
    let run = run.as_ref().ok_or_else(|| err("E_BACKUP", &dir))?;
    let dest = run.join(digest(r.target.as_os_str().as_encoded_bytes()));
    disk(situ_pal::publish_private(&dest, &bytes, false), &dest)?;
    Ok(dest)
}
pub(super) fn process_check(rows: &[Row]) -> R<()> {
    let names: BTreeSet<_> = rows
        .iter()
        .filter(|r| matches!(r.action, "publish" | "prune" | "replace_privileged"))
        .flat_map(|r| r.conflict_processes.iter().cloned())
        .collect();
    if names.is_empty() {
        return Ok(());
    }
    let origin = rows
        .iter()
        .find(|r| !r.conflict_processes.is_empty())
        .map(|r| r.target.as_path())
        .unwrap_or(Path::new("."));
    check_process_names(&names, origin)
}
pub(super) fn check_process_names(names: &BTreeSet<String>, origin: &Path) -> R<()> {
    if names.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let output = disk(
            std::process::Command::new("/bin/ps")
                .args(["-A", "-o", "comm="])
                .output(),
            origin,
        )?;
        if !output.status.success() {
            return Err(err("E_PROCESS_PROBE", origin));
        }
        let text = String::from_utf8(output.stdout).map_err(|_| err("E_PROCESS_PROBE", origin))?;
        for line in text.lines() {
            let path = Path::new(line.trim());
            if names
                .iter()
                .any(|n| path == Path::new(n) || path.file_name() == Some(n.as_str().as_ref()))
            {
                return Err(err("E_CONFLICT_PROCESS", origin));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let exe = PathBuf::from(
            std::env::var_os("SystemRoot").ok_or_else(|| err("E_PROCESS_PROBE", origin))?,
        )
        .join("System32/tasklist.exe");
        let out = disk(
            std::process::Command::new(exe)
                .args(["/NH", "/FO", "CSV"])
                .output(),
            origin,
        )?;
        if !out.status.success() {
            return Err(err("E_PROCESS_PROBE", origin));
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let name = line.trim_start_matches('"').split('"').next().unwrap_or("");
            if names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                return Err(err("E_CONFLICT_PROCESS", origin));
            }
        }
        Ok(())
    }
}
pub(super) fn sync_blocked(rows: &[Row], groups: &shared::Groups, up: &Value) -> bool {
    let atoms = up
        .get("atoms")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let planned = |p: &Path, k: Option<&str>| {
        atoms.iter().any(|v| {
            v.get("target")
                .and_then(Value::as_str)
                .is_some_and(|t| Path::new(t) == p)
                && k.is_none_or(|k| v["atom"] == k)
        })
    };
    if rows.iter().any(|r| {
        r.action.starts_with("E_") && (r.action != "E_LOCAL_DRIFT" || !planned(&r.target, None))
    }) {
        return true;
    }
    serde_json::to_value(groups)
        .ok()
        .as_ref()
        .and_then(Value::as_object)
        .is_none_or(|gs| {
            gs.iter().any(|(p, g)| {
                g["atoms"].as_object().is_some_and(|ops| {
                    ops.iter().any(|(key, op)| {
                        op["action"].as_str().is_some_and(|a| {
                            a.starts_with("E_")
                                && (a != "E_LOCAL_DRIFT" || !planned(Path::new(p), Some(key)))
                        })
                    })
                })
            })
        })
}
pub(super) fn shared_paths(groups: &shared::Groups) -> R<Vec<PathBuf>> {
    let snapshot = serde_json::to_value(groups).map_err(|_| err("E_PLAN", Path::new(".")))?;
    let mut paths = vec![];
    for (p, g) in snapshot.as_object().into_iter().flatten() {
        paths.push(PathBuf::from(p));
        if let Some(lock) = g["lock"].as_str() {
            paths.push(PathBuf::from(lock))
        }
    }
    Ok(paths)
}
pub(super) fn physical_claims(
    rows: &[Row],
    groups: &shared::Groups,
    ledger: &Ledger,
    others: &BTreeMap<String, Ledger>,
) -> R<()> {
    {
        let mut seen = BTreeMap::new();
        let snapshot = serde_json::to_value(groups).map_err(|_| err("E_PLAN", Path::new(".")))?;
        let mut paths = rows
            .iter()
            .map(|r| r.target.clone())
            .collect::<BTreeSet<_>>();
        for (p, g) in snapshot.as_object().into_iter().flatten() {
            paths.insert(p.into());
            if let Some(s) = g.get("lock").and_then(Value::as_str) {
                paths.insert(s.into());
            }
        }
        for l in std::iter::once(ledger).chain(others.values()) {
            paths.extend(l.files.keys().cloned());
            for (p, g) in &l.shared {
                paths.insert(p.clone());
                paths.insert(g.lock.clone());
            }
        }
        // Alias detection compares distinct claimed paths. With no pair to
        // compare, don't require an unprivileged identity handle just to plan
        // a private file operation. The publisher still checks its link count.
        if paths.len() < 2 {
            return Ok(());
        }
        for p in paths {
            if metadata(&p)?.is_some_and(|m| m.is_file())
                && seen
                    .insert(disk(situ_pal::file_identity(&p), &p)?.0, p.clone())
                    .is_some()
            {
                return Err(err("E_OWNER_CONFLICT", &p));
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Legacy {
    prune: Option<Value>,
    repo: String,
    unit: String,
    hash: Option<String>,
}
pub(super) fn baselines(
    cmd: &Command,
    env: &Env,
    root: &Root,
    ledger: &mut Ledger,
    rows: &[Row],
    groups: &shared::Groups,
) -> R<(Value, u8)> {
    let _guards = if matches!(cmd, Command::MigrateDoter { preview: true, .. }) {
        vec![]
    } else {
        groups.locks()?
    };
    let mut next = ledger.clone();
    let mut imported = vec![];
    let mut issues = vec![];
    let mut changes = vec![];
    let preview = match cmd {
        Command::MigrateDoter {
            unit,
            from,
            preview,
        } => {
            let src = from
                .clone()
                .unwrap_or_else(|| env.state.with_file_name("doter").join("state.json"));
            if !metadata(&src)?.is_some_and(|m| m.is_file()) {
                return Err(err("E_DOTER_LEDGER", &src));
            }
            let legacy: BTreeMap<PathBuf, BTreeMap<String, Legacy>> =
                serde_json::from_slice(&disk(fs::read(&src), &src)?)
                    .map_err(|_| err("E_DOTER_LEDGER", &src))?;
            for (p, records) in legacy {
                for (key, record) in records {
                    if &record.unit != unit {
                        continue;
                    }
                    let mapped = rows.iter().find(|r| {
                        r.target == p
                            && r.unit == *unit
                            && key
                                == match r.kind {
                                    Kind::File => "file",
                                    Kind::Link => "link",
                                }
                            && !matches!(r.action, "release" | "prune")
                    });
                    let convert = || -> Option<(&Row, String)> {
                        if record.repo != root.repo_id {
                            return None;
                        }
                        let row = mapped?;
                        let old = record.hash.as_ref()?;
                        let expected = if row.kind == Kind::File {
                            let (hash, mode) = old.split_once(':')?;
                            let correct = match row.mode {
                                Some(n) => format!("Some({n})"),
                                None => "None".into(),
                            };
                            if mode != correct {
                                return None;
                            }
                            hash
                        } else {
                            old
                        };
                        if expected.len() != 64
                            || !expected.bytes().all(|b| b.is_ascii_hexdigit())
                            || row.base.as_deref().is_some_and(|h| h != expected)
                        {
                            return None;
                        }
                        Some((row, expected.to_owned()))
                    };
                    if let Some((r, base)) = convert() {
                        changes.push((r, base));
                    } else if record.repo == root.repo_id
                        && let Some(hash) = &record.hash
                        && let Some(atom) = groups.import_doter(
                            &mut next,
                            &p,
                            unit,
                            &key,
                            hash,
                            record.prune.as_ref(),
                        )?
                    {
                        imported.push(atom);
                    } else {
                        issues.push(json!({"file":p,"atom":key,"code":"E_DOTER_MAPPING"}));
                    }
                }
            }
            *preview
        }
        Command::Adopt {
            from_local,
            from_repo,
            ..
        } => {
            let only = &env.only;
            let (shared, blocked) =
                groups.adopt(&mut next, *from_local, *from_repo, only.as_deref())?;
            let mut matched = !shared.is_empty() || !blocked.is_empty();
            imported.extend(shared);
            issues.extend(blocked);
            for r in rows {
                if only
                    .as_deref()
                    .is_some_and(|k| k != r.target.to_string_lossy())
                    || matches!(r.action, "release" | "prune")
                {
                    continue;
                }
                matched = true;
                let base = if *from_local {
                    r.local.clone()
                } else if *from_repo || r.local.as_ref() == Some(&r.desired) {
                    Some(r.desired.clone())
                } else {
                    None
                };
                if let Some(base) = base {
                    changes.push((r, base));
                } else {
                    issues.push(json!({"file":r.target,"code":"E_ADOPT_SIDE"}));
                }
            }
            if !matched && only.is_some() {
                return Err(err("E_ATOM_UNKNOWN", &env.repo));
            }
            false
        }
        _ => return Err(err("E_COMMAND", &env.repo)),
    };
    for (r, h) in changes {
        next.files.insert(
            r.target.clone(),
            Atom {
                unit: r.unit.clone(),
                kind: r.kind,
                on_remove: r.on_remove,
                base: Some(h),
            },
        );
        imported.push(json!(r.target));
    }
    let status = if issues.is_empty() { 0 } else { 3 };
    if status == 0 && !preview && !imported.is_empty() {
        save(env, &root.repo_id, &next)?;
        *ledger = next;
    }
    Ok((
        json!({"preview":preview,"mapped":imported,"blocked":issues}),
        status,
    ))
}
