//! Repository write-back. The caller owns the state lock across both halves of sync.
use super::*;

/// Resolve the nearest worktree marker (including a linked worktree's gitfile).
fn gitdir(repo: &Path) -> R<Option<PathBuf>> {
    for parent in repo.ancestors() {
        let entry = parent.join(".git");
        let Some(meta) = metadata(&entry)? else {
            continue;
        };
        let dir = if meta.is_dir() {
            entry.clone()
        } else if meta.is_file() {
            let text = disk(fs::read_to_string(&entry), &entry)?;
            let pointer = text
                .trim_end_matches(['\r', '\n'])
                .strip_prefix("gitdir: ")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| err("E_GIT_DIR", &entry))?;
            disk(parent.join(pointer).canonicalize(), &entry)?
        } else {
            return Err(err("E_GIT_DIR", &entry));
        };
        if !dir.is_dir() {
            return Err(err("E_GIT_DIR", &dir));
        }
        return Ok(Some(dir));
    }
    Ok(None)
}

pub(super) fn git_idle(repo: &Path) -> R<()> {
    if let Some(dir) = gitdir(repo)? {
        for marker in [
            "index.lock",
            "MERGE_HEAD",
            "rebase-merge",
            "rebase-apply",
            "REBASE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "sequencer",
            "BISECT_START",
        ] {
            if metadata(&dir.join(marker))?.is_some() {
                return Err(err("E_GIT_BUSY", &dir));
            }
        }
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    matches!((situ_pal::file_identity(a), situ_pal::file_identity(b)), (Ok((a, _)), Ok((b, _))) if a == b)
}

fn check_source(env: &Env, path: &Path) -> R<fs::Metadata> {
    let rel = path
        .strip_prefix(&env.repo)
        .map_err(|_| err("E_SOURCE_ESCAPE", path))?;
    if rel
        .components()
        .any(|c| c.as_os_str().eq_ignore_ascii_case(".git"))
        || ["situ.toml", "situ-lock.json"]
            .iter()
            .any(|p| same_file(path, &env.repo.join(p)))
        || disk(path.canonicalize(), path)? != path
    {
        return Err(err("E_PULL_SOURCE", path));
    }
    if let Some(dir) = gitdir(path.parent().unwrap_or(&env.repo))? {
        let common = dir.join("commondir");
        if path.starts_with(&dir)
            || (metadata(&common)?.is_some()
                && path.starts_with(disk(
                    dir.join(disk(fs::read_to_string(&common), &common)?.trim_end())
                        .canonicalize(),
                    &common,
                )?))
        {
            return Err(err("E_PULL_SOURCE", path));
        }
    }
    let m = disk(fs::symlink_metadata(path), path)?;
    if !m.is_file() {
        return Err(err("E_PULL_SOURCE", path));
    }
    if disk(situ_pal::file_identity(path), path)?.1 != 1 {
        return Err(err("E_PULL_SOURCE_ALIAS", path));
    }
    Ok(m)
}

/// Inventory source declarations, not targets: inactive and unselected consumers must
/// remain frozen even if they have never appeared in a ledger.
struct Inputs {
    manifests: BTreeMap<PathBuf, Vec<u8>>,
    uses: Vec<(String, PathBuf, Option<Eol>)>,
    globs: Vec<(PathBuf, glob::Pattern)>,
}
impl Inputs {
    fn load(env: &Env, root: &Root) -> R<Self> {
        let mut s = Self {
            manifests: BTreeMap::new(),
            uses: vec![],
            globs: vec![],
        };
        let path = env.repo.join("situ.toml");
        s.manifests
            .insert(path.clone(), disk(fs::read(&path), &path)?);
        for (name, dir) in &root.units {
            let dir = env.repo.join(dir);
            let path = dir.join("unit.toml");
            let real = disk(path.canonicalize(), &path)?;
            if !real.starts_with(&env.repo) {
                return Err(err("E_MANIFEST_ESCAPE", &path));
            }
            let bytes = disk(fs::read(&path), &path)?;
            let doc: toml::Table = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| toml::from_str(s).ok())
                .ok_or_else(|| err("E_MANIFEST_INVALID", &path))?;
            s.manifests.insert(path.clone(), bytes);
            for r in doc
                .get("resources")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                if let Some(src) = r.get("source").and_then(|v| v.as_str()) {
                    let raw = dir.join(env.expand(src, &dir, 0)?);
                    let real = match raw.canonicalize() {
                        Ok(p) => p,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return disk(Err(e), &raw),
                    };
                    let literal = r.get("type").and_then(|v| v.as_str()) == Some("file")
                        && !src.contains("${")
                        && raw == real;
                    let eol = match r.get("eol").and_then(|v| v.as_str()).unwrap_or("preserve") {
                        "lf" => Eol::Lf,
                        "crlf" => Eol::Crlf,
                        "binary" => Eol::Binary,
                        _ => Eol::Preserve,
                    };
                    s.uses.push((name.clone(), real, literal.then_some(eol)));
                }
                if let Some(pattern) = r.get("source_glob").and_then(|v| v.as_str()) {
                    let pattern = dir.join(env.expand(pattern, &dir, 0)?);
                    let prefix: PathBuf = pattern
                        .components()
                        .take_while(|c| !c.as_os_str().to_string_lossy().contains(['*', '?', '[']))
                        .collect();
                    let tail = pattern
                        .strip_prefix(&prefix)
                        .ok()
                        .and_then(|p| p.to_str())
                        .ok_or_else(|| err("E_GLOB", &path))?;
                    if let Ok(base) = prefix.canonicalize() {
                        s.globs.push((
                            base,
                            glob::Pattern::new(tail).map_err(|_| err("E_GLOB", &path))?,
                        ));
                    }
                }
            }
        }
        Ok(s)
    }
    fn glob_uses(&self, source: &Path) -> bool {
        self.globs
            .iter()
            .any(|(p, g)| source.strip_prefix(p).is_ok_and(|s| g.matches_path(s)))
    }

    fn check_manifest_output(&self, path: &Path) -> R<()> {
        if self
            .uses
            .iter()
            .any(|(_, p, _)| same_file(p, path) || path.starts_with(p))
            || self.glob_uses(path)
        {
            return Err(err("E_PULL_SOURCE_ALIAS", path));
        }
        Ok(())
    }

    fn inverse(&self, row: &Row, local: &[u8]) -> R<()> {
        let source = &row.source;
        let mut uses = self
            .uses
            .iter()
            .filter(|(_, p, _)| same_file(p, source) || source.starts_with(p));
        let first = uses.next();
        if uses.next().is_some()
            || self
                .manifests
                .keys()
                .any(|m| m.canonicalize().is_ok_and(|p| same_file(&p, source)))
            || self.glob_uses(source)
        {
            return Err(err("E_PULL_SOURCE_ALIAS", source));
        }
        let eol = first
            .filter(|(unit, _, _)| unit == &row.unit)
            .and_then(|(_, _, eol)| *eol)
            .ok_or_else(|| err("E_PULL_LOSSY", source))?;
        if row.kind != Kind::File
            || disk(fs::read(source), source)? != row.payload
            || render(local, Some(local), eol, source)? != local
        {
            return Err(err("E_PULL_LOSSY", source));
        }
        Ok(())
    }
}

fn check_manifests(manifests: &BTreeMap<PathBuf, Vec<u8>>) -> R<()> {
    for (path, bytes) in manifests {
        if disk(fs::read(path), path)? != *bytes {
            return Err(err("E_MANIFEST_CHANGED", path));
        }
    }
    Ok(())
}

struct Whole<'a> {
    row: &'a Row,
    bytes: Vec<u8>,
    record_source_hash: Option<String>,
    write: bool,
}
impl Whole<'_> {
    fn commit(&self, env: &Env, root: &Root, ledger: &mut Ledger) -> R<()> {
        let r = self.row;
        if disk(situ_pal::entry(&r.target), &r.target)? != r.target
            || current(&r.target, r.kind)?.as_deref() != Some(&self.bytes)
        {
            return Err(err("E_TARGET_CHANGED", &r.target));
        }
        if self.write {
            git_idle(r.source.parent().unwrap_or(&env.repo))?;
            let m = check_source(env, &r.source)?;
            if let Err(e) = situ_pal::publish_checked(
                &r.source,
                &self.bytes,
                situ_pal::PublishMode::Exact(m.permissions()),
                &r.payload,
            ) {
                return if e.to_string() == "E_TARGET_CHANGED" {
                    Err(err("E_SOURCE_CHANGED", &r.source))
                } else {
                    disk(Err(e), &r.source)
                };
            }
            if disk(fs::read(&r.source), &r.source)? != self.bytes {
                return Err(err("E_VERIFY", &r.source));
            }
        } else if let Some(before) = &self.record_source_hash
            && digest(&disk(fs::read(&r.source), &r.source)?) != *before
        {
            return Err(err("E_SOURCE_CHANGED", &r.source));
        }
        ledger.files.insert(
            r.target.clone(),
            Atom {
                unit: r.unit.clone(),
                kind: r.kind,
                on_remove: r.on_remove,
                base: r.local.clone(),
            },
        );
        save(env, &root.repo_id, ledger)
    }
    fn diff_entry(&self) -> Option<Value> {
        if !self.write {
            return None;
        }
        if self.row.sensitive || self.row.private {
            return Some(json!({
                "target": self.row.target,
                "source": self.row.source,
                "redacted": true
            }));
        }
        let repo_text = std::str::from_utf8(&self.row.payload).ok()?;
        let local_text = std::str::from_utf8(&self.bytes).ok()?;
        situ_core::diff::unified(
            &format!("repo:{}", self.row.source.display()),
            &format!("local:{}", self.row.target.display()),
            repo_text,
            local_text,
            3,
        )
        .map(|unified| {
            json!({
                "target": self.row.target,
                "source": self.row.source,
                "unified": unified
            })
        })
    }
}

fn whole_plan<'a>(
    env: &Env,
    root: &Root,
    rows: &'a [Row],
    only: bool,
    atoms: &mut Vec<Value>,
    blocked: &mut Vec<Value>,
) -> R<(Vec<Whole<'a>>, Option<Inputs>)> {
    let mut jobs = vec![];
    let mut inputs = None;
    for r in rows.iter().filter(|r| r.pull_source) {
        let write = match r.action {
            "E_LOCAL_DRIFT" => true,
            "E_CONFLICT" | "E_UNBASELINED" if env.prefer_local && !only => true,
            "record" if !only => false,
            "E_UNBASELINED" | "E_CONFLICT" => {
                blocked.push(json!({"unit":r.unit,"target":r.target,"code":r.action}));
                continue;
            }
            _ => continue,
        };
        let Some(bytes) = current(&r.target, r.kind)? else {
            blocked.push(json!({"unit":r.unit,"target":r.target,"code":"E_PULL_LOSSY"}));
            continue;
        };
        if Some(digest(&bytes)) != r.local {
            return Err(err("E_TARGET_CHANGED", &r.target));
        }
        if write {
            let inventory = match &mut inputs {
                Some(i) => i,
                slot @ None => slot.insert(Inputs::load(env, root)?),
            };
            git_idle(r.source.parent().unwrap_or(&env.repo))?;
            let validation = (|| {
                check_source(env, &r.source)?;
                inventory.inverse(r, &bytes)
            })();
            if let Err(Diagnostic(code, p, 3, _)) = &validation {
                blocked.push(json!({"unit":r.unit,"target":r.target,"file":p,"code":code}));
                continue;
            }
            validation?;
        }
        atoms.push(json!({"unit":r.unit,"manifest":env.repo.join(&root.units[&r.unit]).join("unit.toml"),"source":r.source,"target":r.target,"base":r.base,"repo":r.desired,"local":r.local,"action":if write{"pull"}else{"record"}}));
        jobs.push(Whole {
            row: r,
            bytes,
            record_source_hash: if !write && r.kind == Kind::File {
                Some(digest(&disk(fs::read(&r.source), &r.source)?))
            } else {
                None
            },
            write,
        });
    }
    Ok((jobs, inputs))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    env: &Env,
    root: &Root,
    ledger: &mut Ledger,
    others: &BTreeMap<String, Ledger>,
    selection: &[String],
    rows: &[Row],
    groups: &shared::Groups,
    write: bool,
    only: bool,
    expect: Option<&str>,
    include_diffs: bool,
) -> R<(Value, u8)> {
    // Snapshot before any plan builder reads a manifest. Compare the complete set
    // before the first publication, not just when each individual file is visited.
    let mut manifest_guards = BTreeMap::new();
    if write {
        let paths = root
            .units
            .iter()
            .filter(|(u, _)| selection.is_empty() || selection.contains(u))
            .map(|(_, dir)| env.repo.join(dir).join("unit.toml"))
            .chain(std::iter::once(env.repo.join("situ.toml")));
        for path in paths {
            if !disk(path.canonicalize(), &path)?.starts_with(&env.repo) {
                return Err(err("E_MANIFEST_ESCAPE", &path));
            }
            manifest_guards.insert(path.clone(), disk(fs::read(&path), &path)?);
        }
    }
    let shared = groups.pull_plan(env, root, ledger, selection, only)?;
    let mut atoms = shared.atoms.clone();
    let mut blocked = shared.blocked.clone();
    let (whole, mut inputs) = whole_plan(env, root, rows, only, &mut atoms, &mut blocked)?;
    for path in shared
        .atoms
        .iter()
        .filter(|a| a["action"] == "pull")
        .filter_map(|a| a["manifest"].as_str())
        .collect::<BTreeSet<_>>()
    {
        let inventory = match &mut inputs {
            Some(i) => i,
            slot @ None => slot.insert(Inputs::load(env, root)?),
        };
        let path = Path::new(path);
        git_idle(path.parent().unwrap_or(&env.repo))?;
        inventory.check_manifest_output(path)?;
    }
    let plan = digest(
        json!([
            "pull",
            root.repo_id,
            env.repo,
            env.state,
            if selection.is_empty() {
                root.units.keys().collect::<BTreeSet<_>>()
            } else {
                selection.iter().collect()
            },
            env.only,
            env.prefer_local,
            only,
            atoms
        ])
        .to_string()
        .as_bytes(),
    );
    let mut report = json!({"plan_digest":plan,"atoms":atoms,"blocked":blocked});
    if include_diffs && !write {
        let mut diffs = Vec::new();
        for job in &whole {
            if let Some(d) = job.diff_entry() {
                diffs.push(d);
            }
        }
        diffs.extend(shared.diffs());
        report["diffs"] = json!(diffs);
    }
    if !blocked.is_empty() {
        return Ok((report, 3));
    }
    if expect.is_some_and(|e| e != plan) {
        return Err(err("E_PLAN_CHANGED", &env.repo));
    }
    if atoms.is_empty() {
        return Ok((report, 0));
    }
    git_idle(&env.repo)?;
    if !write {
        return Ok((report, 0));
    }
    let _locks = groups.locks()?;
    let fresh: Root = manifest(&env.repo, &env.repo.join("situ.toml"))?;
    if fresh.repo_id != root.repo_id {
        return Err(err("E_PLAN_CHANGED", &env.repo));
    }
    let (rows2, groups2) = preflight(env, &fresh, ledger, others, selection)?;
    let (fresh_report, code) = run(
        env, &fresh, ledger, others, selection, &rows2, &groups2, false, only, None, false,
    )?;
    if code != 0
        || fresh_report["plan_digest"] != plan
        || control::shared_paths(groups)? != control::shared_paths(&groups2)?
    {
        return Err(err("E_PLAN_CHANGED", &env.repo));
    }
    if let Some(i) = inputs {
        for (path, bytes) in i.manifests {
            manifest_guards.entry(path).or_insert(bytes);
        }
    }
    let mut done = vec![];
    let result = (|| {
        for job in whole {
            check_manifests(&manifest_guards)?;
            git_idle(&env.repo)?;
            job.commit(env, root, ledger)?;
            done.push(job.row.source.clone());
        }
        if !shared.atoms.is_empty() {
            check_manifests(&manifest_guards)?;
        }
        shared.commit(groups, env, root, ledger, &mut done)
    })();
    if let Err(Diagnostic(code, path, status, io_kind)) = result {
        let mut out = json!({"code":code,"file":path,"completed":done});
        if let Some(kind) = io_kind {
            out["io_kind"] = json!(kind);
        }
        return Ok((out, if done.is_empty() { status } else { 1 }));
    }
    Ok((json!({"plan_digest":plan,"completed":done}), 0))
}
