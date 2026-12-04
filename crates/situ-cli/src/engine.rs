mod control;
mod diagnostics;
mod live;
mod paths;
mod reverse;
mod shared;
use super::{Cli, Command, Diagnostic, ManifestKind, manifest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use situ_core::data::{Difference, compare};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

type R<T> = Result<T, Diagnostic>;
fn err(code: &'static str, p: &Path) -> Diagnostic {
    Diagnostic(code, p.into(), 3)
}
fn disk<T>(v: io::Result<T>, p: &Path) -> R<T> {
    v.map_err(|_| Diagnostic("E_IO", p.into(), 1))
}
fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() < 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Root {
    repo_id: String,
    #[serde(skip)]
    transient_features: BTreeSet<String>,
    #[serde(default)]
    features: Features,
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    vars: BTreeMap<String, String>,
    #[serde(default)]
    defaults: Defaults,
    units: BTreeMap<String, PathBuf>,
    #[serde(default)]
    #[schemars(with = "Vec<BTreeMap<String,String>>")]
    plugins: Vec<situ_pack::Spec>,
    #[serde(flatten)]
    live: live::RootConfig,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Unit {
    unit: StrictIdentity,
    #[serde(default)]
    resources: Vec<shared::Declaration>,
    #[serde(default)]
    stores: Vec<live::Store>,
    #[serde(default)]
    effects: Vec<live::Effect>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StrictIdentity {
    name: String,
    #[serde(default)]
    conflict_processes: Vec<String>,
    #[serde(default)]
    when: Condition,
}
#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Condition {
    #[serde(default)]
    os: Vec<String>,
    feature: Option<String>,
}
impl Condition {
    fn enabled(&self, root: &Root, ledger: &Ledger, p: &Path) -> R<bool> {
        if self
            .os
            .iter()
            .any(|o| !matches!(o.as_str(), "macos" | "linux" | "windows"))
        {
            return Err(err("E_PLATFORM", p));
        }
        let platform = self.os.is_empty() || self.os.iter().any(|o| o == std::env::consts::OS);
        let Some(f) = &self.feature else {
            return Ok(platform);
        };
        if !root.features.optional.contains(f) && !root.features.required.contains(f) {
            return Err(err("E_FEATURE_UNKNOWN", p));
        }
        Ok(platform
            && (root.features.required.contains(f)
                || ledger.enabled_features.contains(f)
                || root.transient_features.contains(f)))
    }
}
#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Features {
    #[serde(default)]
    required: BTreeSet<String>,
    #[serde(default)]
    optional: BTreeSet<String>,
}
#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Profile {
    #[serde(default)]
    vars: BTreeMap<String, String>,
    #[serde(default)]
    features: BTreeSet<String>,
}
#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Defaults {
    direction: Option<String>,
    #[serde(default)]
    on_remove: OnRemove,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Resource {
    #[serde(rename = "type")]
    kind: Kind,
    source: Option<String>,
    source_glob: Option<String>,
    windows_dir_link: Option<String>,
    direction: Option<String>,
    content: Option<String>,
    template: Option<String>,
    target: Option<paths::Target>,
    target_dir: Option<paths::Target>,
    #[serde(default)]
    on_remove: Option<OnRemove>,
    #[serde(default)]
    when: Condition,
    #[serde(default)]
    eol: Eol,
    mode: Option<String>,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    elevate: bool,
    #[serde(default)]
    sensitive: bool,
    #[serde(default)]
    backup: bool,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Kind {
    File,
    Link,
}
#[derive(Clone, Copy, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Eol {
    #[default]
    Preserve,
    Lf,
    Crlf,
    Binary,
}
#[derive(Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum OnRemove {
    #[default]
    Abandon,
    Prune,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Atom {
    unit: String,
    kind: Kind,
    #[serde(default)]
    on_remove: OnRemove,
    base: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    schema_version: u32,
    #[serde(flatten)]
    live: live::LedgerState,
    #[serde(default)]
    enabled_features: BTreeSet<String>,
    writer_worktree: PathBuf,
    files: BTreeMap<PathBuf, Atom>,
    #[serde(default)]
    shared: BTreeMap<PathBuf, shared::Claims>,
}
struct Env {
    isolated: bool,
    repo: PathBuf,
    home: PathBuf,
    state: PathBuf,
    temporary: bool,
    active_features: BTreeSet<String>,
    vars: BTreeMap<String, String>,
    prefer_repo: bool,
    prefer_local: bool,
    only: Option<String>,
}
impl Env {
    fn load(cli: &Cli) -> R<Self> {
        let repo = disk(cli.repo.canonicalize(), &cli.repo)?;
        let home = cli
            .home
            .clone()
            .or_else(|| {
                std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                    .map(PathBuf::from)
            })
            .ok_or_else(|| err("E_HOME", &repo))?;
        let home = disk(home.canonicalize(), &home)?;
        let state = cli.state_dir.clone().unwrap_or_else(|| {
            if cli.home.is_none()
                && let Some(p) = std::env::var_os(if cfg!(windows) {
                    "LOCALAPPDATA"
                } else {
                    "XDG_STATE_HOME"
                })
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                return p;
            }
            if cfg!(windows) {
                home.join("AppData/Local")
            } else {
                home.join(".local/state")
            }
        });
        let state = disk(situ_pal::entry(&state.join("situ")), &state)?;
        if cli.home.is_some() && cli.state_dir.is_none() && !state.starts_with(&home) {
            return Err(err("E_ISOLATED_WRITE_ESCAPE", &state));
        }
        if state.starts_with(&repo) || repo.starts_with(&state) {
            return Err(err("E_OWNER_CONFLICT", &state));
        }
        Ok(Self {
            repo,
            home,
            state,
            isolated: cli.home.is_some(),
            temporary: cli.profile.is_some() || !cli.feature.is_empty(),
            active_features: cli.feature.iter().cloned().collect(),
            vars: BTreeMap::new(),
            prefer_repo: cli.prefer_repo,
            prefer_local: cli.prefer_local,
            only: cli.only.clone(),
        })
    }
}
fn metadata(p: &Path) -> R<Option<fs::Metadata>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => disk(Err(e), p),
    }
}
fn directory(p: &Path, create: bool) -> R<()> {
    match metadata(p)? {
        Some(m) if m.is_dir() => Ok(()),
        Some(_) => Err(err("E_UNSAFE_PATH", p)),
        None if create => disk(fs::create_dir_all(p), p),
        None => Ok(()),
    }
}
fn lock(env: &Env) -> R<File> {
    directory(&env.state, true)?;
    let p = env.state.join(".lock");
    if metadata(&p)?.is_some_and(|m| !m.is_file()) {
        return Err(err("E_UNSAFE_PATH", &p));
    }
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = disk(o.open(&p), &p)?;
    f.try_lock().map_err(|_| Diagnostic("E_LOCKED", p, 1))?;
    Ok(f)
}
fn ledgers(env: &Env) -> R<BTreeMap<String, Ledger>> {
    directory(&env.state, false)?;
    let dir = env.state.join("repos");
    directory(&dir, false)?;
    let mut out = BTreeMap::new();
    if metadata(&dir)?.is_none() {
        return Ok(out);
    }
    for f in disk(fs::read_dir(&dir), &dir)? {
        let p = disk(f, &dir)?.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if !metadata(&p)?.is_some_and(|m| m.is_file()) {
            return Err(err("E_LEDGER", &p));
        }
        if !disk(situ_pal::is_private(&p), &p)? {
            return Err(err("E_LEDGER_PERMISSIONS", &p));
        }
        let ledger: Ledger =
            serde_json::from_slice(&disk(fs::read(&p), &p)?).map_err(|_| err("E_LEDGER", &p))?;
        if ledger.schema_version != 1 {
            return Err(err("E_LEDGER_VERSION", &p));
        }
        out.insert(
            p.file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| err("E_LEDGER", &p))?
                .to_owned(),
            ledger,
        );
    }
    Ok(out)
}
fn save(env: &Env, id: &str, ledger: &Ledger) -> R<()> {
    let dir = env.state.join("repos");
    directory(&dir, true)?;
    let p = dir.join(format!("{id}.json"));
    let bytes = serde_json::to_vec(ledger).map_err(|_| err("E_LEDGER", &p))?;
    disk(
        situ_pal::publish_private(&p, &bytes, metadata(&p)?.is_some()),
        &p,
    )
}
#[derive(Serialize)]
struct Row {
    needs_privileged_read: bool,
    resource: Option<usize>,
    materialize: Option<PathBuf>,
    junction: bool,
    unit: String,
    on_remove: OnRemove,
    target: PathBuf,
    kind: Kind,
    base: Option<String>,
    local: Option<String>,
    desired: String,
    action: &'static str,
    #[serde(skip)]
    payload: Vec<u8>,
    source: PathBuf,
    mode: Option<u32>,
    prior_mode: Option<u32>,
    pull_source: bool,
    elevate: bool,
    backup: bool,
    conflict_processes: Vec<String>,
}
fn current(p: &Path, k: Kind) -> R<Option<Vec<u8>>> {
    let Some(m) = metadata(p)? else {
        return Ok(None);
    };
    match k {
        Kind::File if m.is_file() => disk(fs::read(p), p).map(Some),
        Kind::Link if m.is_symlink() => {
            let raw = disk(fs::read_link(p), p)?;
            let raw = p.with_file_name(raw);
            Ok(Some(
                raw.to_str()
                    .ok_or_else(|| err("E_PATH_ENCODING", p))?
                    .as_bytes()
                    .to_vec(),
            ))
        }
        _ => Err(err("E_TARGET_TYPE", p)),
    }
}
fn render(source: &[u8], local: Option<&[u8]>, eol: Eol, p: &Path) -> R<Vec<u8>> {
    if matches!(eol, Eol::Binary) {
        return Ok(source.into());
    }
    let bom = b"\xef\xbb\xbf";
    let local = local.unwrap_or_default();
    let decode = |s: &[u8]| std::str::from_utf8(s).is_ok() && !s.contains(&0);
    if !decode(source) || !decode(local) {
        return Err(err("E_TEXT_ENCODING", p));
    }
    let crlf = match eol {
        Eol::Crlf => true,
        Eol::Preserve => local.windows(2).any(|s| s == b"\r\n"),
        _ => false,
    };
    let text = std::str::from_utf8(source.strip_prefix(bom).unwrap_or(source))
        .map_err(|_| err("E_TEXT_ENCODING", p))?
        .replace("\r\n", "\n");
    let mut bytes = Vec::new();
    if local.starts_with(bom) || source.starts_with(bom) {
        bytes.extend(bom)
    }
    if crlf {
        bytes.extend(text.replace('\n', "\r\n").bytes())
    } else {
        bytes.extend(text.bytes())
    }
    Ok(bytes)
}
fn preflight(
    env: &Env,
    root: &Root,
    ledger: &Ledger,
    others: &BTreeMap<String, Ledger>,
    selection: &[String],
) -> R<(Vec<Row>, shared::Groups)> {
    let (rows, groups, issues) = compile_files(env, root, ledger, others, selection)?;
    if let Some(error) = issues.into_iter().next() {
        Err(error.error)
    } else {
        Ok((rows, groups))
    }
}
fn worker_path(target: &Path) -> R<PathBuf> {
    situ_elevation::managed_target(target).map_err(|_| err("E_ELEVATION_REQUIRED", target))
}
struct CompileIssue {
    error: Diagnostic,
    unit: String,
    resource: Option<usize>,
}
fn compile_files(
    env: &Env,
    root: &Root,
    ledger: &Ledger,
    others: &BTreeMap<String, Ledger>,
    selection: &[String],
) -> R<(Vec<Row>, shared::Groups, Vec<CompileIssue>)> {
    use rayon::prelude::*;
    let mut evaluated = ledger.clone();
    evaluated
        .enabled_features
        .extend(env.active_features.iter().cloned());
    let ledger = &evaluated;
    let mut groups = shared::Groups::default();
    let mut frozen = BTreeSet::new();
    if selection.iter().any(|n| !root.units.contains_key(n)) {
        return Err(err("E_UNIT_UNKNOWN", &env.repo));
    }
    let selected: Vec<_> = root
        .units
        .iter()
        .filter(|(name, _)| selection.is_empty() || selection.contains(name))
        .collect();
    let plans: Vec<_> = selected
        .into_par_iter()
        .map(|(name, dir)| {
            let mut resource = None;
            let plan = (|| -> R<_> {
                let mut groups = shared::Groups::default();
                let mut rows = Vec::<Row>::new();
                let dir = env.repo.join(dir);
                let manifest_path = dir.join("unit.toml");
                let unit: Unit = manifest(&env.repo, &manifest_path)?;
                if &unit.unit.name != name {
                    return Err(err("E_UNIT_NAME", &manifest_path));
                }
                if !unit.unit.when.enabled(root, ledger, &manifest_path)? {
                    return Ok((rows, groups, Some(name.clone())));
                }
                for (index, declaration) in unit.resources.into_iter().enumerate() {
                    resource = Some(index);
                    let r = match declaration {
                        shared::Declaration::Whole(r) => r,
                        shared::Declaration::Fragment(f) => {
                            f.collect(env, root, ledger, (name, index), &dir, &mut groups)?;
                            continue;
                        }
                    };
                    if !r.when.enabled(root, ledger, &manifest_path)? {
                        continue;
                    }
                    let direction = r
                        .direction
                        .as_deref()
                        .or(root.defaults.direction.as_deref())
                        .unwrap_or("one_way");
                    if !matches!(direction, "one_way" | "two_way")
                        || (r.kind == Kind::Link && direction == "two_way")
                    {
                        return Err(err("E_DIRECTION", &manifest_path));
                    }
                    let pull_source = direction == "two_way";
                    let on_remove = r.on_remove.unwrap_or(root.defaults.on_remove);
                    for (source, p) in paths::expand_resource(&r, env, &dir, |p| {
                        ledger.files.get(p).is_some_and(|a| a.unit == *name)
                    })? {
                        let transition = ledger.files.get(&p).is_some_and(|a| {
                            a.unit == *name && a.kind == Kind::Link && r.kind == Kind::File
                        });
                        let materialize =
                            if transition && metadata(&p)?.is_some_and(|m| m.is_symlink()) {
                                Some(disk(fs::read_link(&p), &p)?)
                            } else {
                                None
                            };
                        if r.windows_dir_link.is_some()
                            && !(r.kind == Kind::Link
                                && source.is_dir()
                                && r.windows_dir_link.as_deref() == Some("junction"))
                        {
                            return Err(err("E_LINK_POLICY", &p));
                        }
                        let overlaps = |other: &Path| p.starts_with(other) || other.starts_with(&p);
                        if rows.iter().any(|r| overlaps(&r.target))
                            || others.values().any(|l| l.files.keys().any(|k| overlaps(k)))
                            || ledger.files.iter().any(|(k, a)| {
                                overlaps(k)
                                    && (k != &p
                                        || a.unit != *name
                                        || (a.kind != r.kind && !transition))
                            })
                        {
                            return Err(err("E_OWNER_CONFLICT", &p));
                        }
                        let needs_read = r.elevate && metadata(&p)?.is_some();
                        if r.kind == Kind::File
                            && materialize.is_none()
                            && env.isolated
                            && metadata(&p)?.is_some_and(|m| m.is_symlink())
                        {
                            return Err(err("E_ISOLATED_WRITE_ESCAPE", &p));
                        }
                        let local = if needs_read {
                            None
                        } else {
                            current(
                                &p,
                                if materialize.is_some() {
                                    Kind::Link
                                } else {
                                    r.kind
                                },
                            )?
                        };
                        let payload = match r.kind {
                            Kind::Link => source
                                .to_str()
                                .ok_or_else(|| err("E_PATH_ENCODING", &source))?
                                .as_bytes()
                                .to_vec(),
                            Kind::File => {
                                if let Some(content) = &r.content {
                                    render(
                                        env.expand(content, &dir, 0)?.as_bytes(),
                                        local.as_deref().filter(|_| materialize.is_none()),
                                        r.eol,
                                        &manifest_path,
                                    )?
                                } else {
                                    if !source.is_file() {
                                        return Err(err("E_SOURCE_TYPE", &source));
                                    }
                                    render(
                                        &if r.template.is_some() {
                                            env.expand(
                                                &disk(fs::read_to_string(&source), &source)?,
                                                &dir,
                                                0,
                                            )?
                                            .into_bytes()
                                        } else {
                                            disk(fs::read(&source), &source)?
                                        },
                                        local.as_deref().filter(|_| materialize.is_none()),
                                        r.eol,
                                        &source,
                                    )?
                                }
                            }
                        };
                        let desired = digest(&payload);
                        let local = local.as_ref().map(|b| digest(b));
                        let base = ledger.files.get(&p).and_then(|a| a.base.clone());
                        let mode = control::requested_mode(&r, &p)?;
                        let prior_mode = if r.elevate {
                            None
                        } else {
                            control::local_mode(&p, mode)?
                        };
                        if r.elevate
                            && (env.isolated
                                || worker_path(&p).is_err()
                                || r.kind != Kind::File
                                || mode != Some(0o600)
                                || on_remove == OnRemove::Prune
                                || pull_source
                                || r.backup)
                        {
                            return Err(err("E_ELEVATION_REQUIRED", &p));
                        }
                        let action = match compare(&desired, base.as_ref(), local.as_ref()) {
                            Difference::Equal { repair_base: false }
                                if ledger
                                    .files
                                    .get(&p)
                                    .is_some_and(|a| a.on_remove == on_remove) =>
                            {
                                "ok"
                            }
                            Difference::Equal { repair_base: false } => "record",
                            Difference::Equal { repair_base: true } => "record",
                            Difference::RepoUpdate | Difference::Create => "publish",
                            Difference::Conflict => "E_CONFLICT",
                            Difference::Unbaselined => "E_UNBASELINED",
                            Difference::LocalDrift => "E_LOCAL_DRIFT",
                        };
                        if materialize.is_some() && (base.is_none() || local != base) {
                            return Err(err("E_LOCAL_DRIFT", &p));
                        }
                        let action = if materialize.is_some() {
                            "publish"
                        } else {
                            action
                        };
                        let action = if needs_read && base.as_ref().is_some_and(|b| b != &desired) {
                            "replace_privileged"
                        } else if needs_read {
                            "inspect_privileged"
                        } else {
                            action
                        };
                        let action = if env.prefer_repo
                            && matches!(action, "E_CONFLICT" | "E_UNBASELINED" | "E_LOCAL_DRIFT")
                            && (r.kind != Kind::Link || base.is_some())
                        {
                            "publish"
                        } else {
                            action
                        };
                        let action = if mode.is_some()
                            && prior_mode != mode
                            && matches!(action, "ok" | "record")
                        {
                            "publish"
                        } else {
                            action
                        };
                        if r.kind == Kind::File
                            && action == "publish"
                            && materialize.is_none()
                            && metadata(&p)?.is_some()
                            && disk(situ_pal::file_identity(&p), &p)?.1 > 1
                        {
                            return Err(err("E_TARGET_HARDLINK", &p));
                        }
                        rows.push(Row {
                            needs_privileged_read: needs_read,
                            resource: Some(index),
                            unit: name.clone(),
                            on_remove,
                            mode,
                            prior_mode,
                            pull_source,
                            elevate: r.elevate,
                            backup: r.backup && !r.sensitive && !r.private && materialize.is_none(),
                            materialize,
                            junction: r.windows_dir_link.is_some(),
                            conflict_processes: unit.unit.conflict_processes.clone(),
                            source,
                            target: p,
                            kind: r.kind,
                            base,
                            local,
                            desired,
                            action,
                            payload,
                        });
                    }
                }
                Ok((rows, groups, None))
            })();
            (name, resource, plan)
        })
        .collect();
    let mut rows = Vec::<Row>::new();
    let mut issues = vec![];
    for (name, index, result) in plans {
        match result {
            Ok((mut unit, fragments, skipped)) => {
                if let Some(name) = skipped {
                    frozen.insert(name);
                }
                for row in &unit {
                    if rows.iter().any(|r| {
                        r.target.starts_with(&row.target) || row.target.starts_with(&r.target)
                    }) {
                        issues.push(CompileIssue {
                            error: err("E_OWNER_CONFLICT", &row.target),
                            unit: row.unit.clone(),
                            resource: row.resource,
                        });
                    }
                }
                rows.append(&mut unit);
                if let Err(e) = groups.merge(fragments) {
                    issues.push(CompileIssue {
                        error: e,
                        unit: name.clone(),
                        resource: None,
                    });
                }
            }
            Err(e) => issues.push(CompileIssue {
                error: e,
                unit: name.clone(),
                resource: index,
            }),
        }
    }
    if !issues.is_empty() {
        return Ok((rows, groups, issues));
    }
    for (p, a) in &ledger.files {
        if env.temporary
            || frozen.contains(&a.unit)
            || !selection.is_empty() && !selection.contains(&a.unit)
        {
            continue;
        }
        if rows.iter().any(|r| &r.target == p) {
            continue;
        }
        let (action, local) = if a.on_remove == OnRemove::Abandon {
            ("release", None)
        } else {
            if env.isolated && !p.starts_with(&env.home)
                || p == &env.home
                || disk(situ_pal::entry(p), p)? != *p
                || [&env.repo, &env.state]
                    .iter()
                    .any(|x| p.starts_with(x) || x.starts_with(p))
            {
                return Err(err("E_ISOLATED_WRITE_ESCAPE", p));
            }
            if others
                .values()
                .any(|l| l.files.keys().any(|k| p.starts_with(k) || k.starts_with(p)))
            {
                return Err(err("E_OWNER_CONFLICT", p));
            }
            let local = current(p, a.kind)?.map(|b| digest(&b));
            let action = if local.is_none() {
                "release"
            } else if local == a.base {
                "prune"
            } else {
                "E_LOCAL_DRIFT"
            };
            (action, local)
        };
        rows.push(Row {
            needs_privileged_read: false,
            resource: None,
            target: p.clone(),
            kind: a.kind,
            source: PathBuf::new(),
            mode: None,
            prior_mode: None,
            pull_source: false,
            elevate: false,
            backup: false,
            materialize: None,
            junction: false,
            conflict_processes: vec![],
            payload: vec![],
            action,
            desired: String::new(),
            base: a.base.clone(),
            local,
            unit: a.unit.clone(),
            on_remove: a.on_remove,
        });
    }
    groups.prepare(env, ledger, others, &rows, |n| {
        !env.temporary
            && !frozen.iter().any(|s| s.as_str() == n)
            && (selection.is_empty() || selection.iter().any(|s| s == n))
    })?;
    control::physical_claims(&rows, &groups, ledger, others)?;
    for p in rows
        .iter()
        .map(|r| r.target.clone())
        .chain(control::shared_paths(&groups)?)
    {
        live::check_file_claims(&p, ledger, others)?;
    }
    if let Some(only) = &env.only {
        rows.retain(|r| r.target.to_str() == Some(only));
        groups.retain_only(only);
    }
    Ok((rows, groups, issues))
}

pub(super) use diagnostics::{parse_manifest, report};
pub(super) fn schema(kind: ManifestKind) -> Value {
    match kind {
        ManifestKind::Protocol => situ_protocol::schema(),
        ManifestKind::Unit => json!(schemars::schema_for!(Unit)),
        ManifestKind::Root => json!(schemars::schema_for!(Root)),
    }
}
pub(super) fn validate(repo: &Path) -> R<(Value, u8)> {
    let repo = disk(repo.canonicalize(), repo)?;
    let path = repo.join("situ.toml");
    let root: Root = manifest(&repo, &path)?;
    let mut issues = vec![];
    if !valid_id(&root.repo_id) {
        issues.push(json!({"code":"E_REPO_ID","file":path}));
    }
    if !root.features.required.is_disjoint(&root.features.optional) {
        issues.push(json!({"code":"E_FEATURE_DUPLICATE","file":path}));
    }
    for (name, dir) in &root.units {
        let path = repo.join(dir).join("unit.toml");
        match manifest::<Unit>(&repo, &path) {
            Err(Diagnostic(code, file, _)) => issues.push(json!({"code":code,"file":file})),
            Ok(unit) => {
                if unit.unit.name != *name {
                    issues.push(json!({"code":"E_UNIT_NAME","file":path}));
                }
                for (i, r) in unit.resources.iter().enumerate() {
                    let code = match r {
                        shared::Declaration::Fragment(f) => f.static_error(),
                        shared::Declaration::Whole(r) => {
                            if [&r.source, &r.source_glob, &r.content, &r.template]
                                .iter()
                                .filter(|s| s.is_some())
                                .count()
                                != 1
                                || r.target.is_some() == r.target_dir.is_some()
                                || (r.kind == Kind::Link
                                    && (r.content.is_some()
                                        || r.template.is_some()
                                        || r.mode.is_some()
                                        || r.private
                                        || r.backup))
                                || (r.source_glob.is_some() && r.kind != Kind::Link)
                                || (r.source.is_some() && r.target.is_none())
                            {
                                Some("E_RESOURCE_SOURCE")
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(code) = code {
                        issues.push(json!({"code":code,"file":path,"resource":i}));
                    }
                }
            }
        }
    }
    let status = if issues.is_empty() { 0 } else { 3 };
    Ok((
        json!({"repo_id":root.repo_id,"units":root.units.keys().collect::<Vec<_>>(),"items":issues,"warnings":[]}),
        status,
    ))
}

pub(super) fn run(cli: &Cli, cmd: &Command) -> R<(Value, u8)> {
    run_inner(cli, cmd, false)
}
fn run_inner(cli: &Cli, cmd: &Command, already_locked: bool) -> R<(Value, u8)> {
    let mut env = Env::load(cli)?;
    let write = matches!(
        cmd,
        Command::Apply { .. }
            | Command::Pull { .. }
            | Command::Sync { .. }
            | Command::Feature { .. }
            | Command::AbandonOrphan { .. }
            | Command::Confirm { .. }
            | Command::Trust { .. }
            | Command::Plugin { .. }
            | Command::SwitchWriter { .. }
            | Command::MigrateDoter { preview: false, .. }
            | Command::Adopt { .. }
    );
    let _lock = if write && !already_locked {
        Some(lock(&env)?)
    } else {
        None
    };
    let path = env.repo.join("situ.toml");
    let mut root: Root = manifest(&env.repo, &path)?;
    if root
        .defaults
        .direction
        .as_deref()
        .is_some_and(|d| !matches!(d, "one_way" | "two_way"))
    {
        return Err(err("E_DIRECTION_UNSUPPORTED", &path));
    }
    if !root.features.required.is_disjoint(&root.features.optional) {
        return Err(err("E_FEATURE_DUPLICATE", &path));
    }
    if !valid_id(&root.repo_id) {
        return Err(err("E_REPO_ID", &path));
    }
    env.vars = root.vars.clone();
    if let Some(p) = &cli.profile {
        let profile = root
            .profiles
            .get(p)
            .ok_or_else(|| err("E_PROFILE_UNKNOWN", &path))?;
        env.active_features.extend(profile.features.iter().cloned());
        env.vars.extend(profile.vars.clone());
    }
    if env
        .active_features
        .iter()
        .any(|f| !root.features.optional.contains(f) && !root.features.required.contains(f))
    {
        return Err(err("E_FEATURE_UNKNOWN", &path));
    }
    root.transient_features = env.active_features.clone();
    let mut others = ledgers(&env)?;
    let mut ledger = others.remove(&root.repo_id).unwrap_or_else(|| Ledger {
        schema_version: 1,
        live: Default::default(),
        enabled_features: BTreeSet::new(),
        writer_worktree: env.repo.clone(),
        files: BTreeMap::new(),
        shared: BTreeMap::new(),
    });
    let mismatch = ledger.writer_worktree != env.repo;
    if let Command::SwitchWriter { from } = cmd {
        if !mismatch || disk(from.canonicalize(), from)? != ledger.writer_worktree {
            return Err(err("E_WORKTREE_MISMATCH", &env.repo));
        }
        ledger.writer_worktree = env.repo.clone();
        save(&env, &root.repo_id, &ledger)?;
        return Ok((json!({"writer_worktree":env.repo}), 0));
    }
    if mismatch && write {
        return Err(err("E_WORKTREE_MISMATCH", &env.repo));
    }
    let selection: &[String] = match cmd {
        Command::Trust { repo_path } => {
            live::trust(&env, &root, *repo_path)?;
            return Ok((json!({"trusted":true,"repo_path":repo_path}), 0));
        }
        Command::Plugin { operation } => {
            let data = PathBuf::from(env.expand("${data_dir}", &env.repo, 0)?);
            let cache = if env.isolated {
                situ_pack::Cache::isolated(&data, &env.home)
                    .map_err(|_| err("E_ISOLATED_WRITE_ESCAPE", &data))?
            } else {
                situ_pack::Cache::new(&data)
            };
            let v = match operation {
                super::PluginOp::Sync => json!(
                    cache
                        .sync(&env.repo, &root.plugins)
                        .map_err(|_| err("E_PLUGIN_SYNC", &env.repo))?
                ),
                super::PluginOp::Update => json!(
                    cache
                        .update(&env.repo, &root.plugins)
                        .map_err(|_| err("E_PLUGIN_UPDATE", &env.repo))?
                ),
                super::PluginOp::Clean => {
                    let repos = others
                        .values()
                        .map(|l| l.writer_worktree.clone())
                        .chain(std::iter::once(env.repo.clone()))
                        .collect::<Vec<_>>();
                    json!({"removed":cache.clean(&repos).map_err(|_|err("E_PLUGIN_CLEAN",&env.repo))?})
                }
            };
            return Ok((v, 0));
        }
        Command::Health { units } => {
            let report = live::health(&env, &root, &ledger, units)?;
            let status = if report["checks"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v["status"] == "blocked"))
            {
                3
            } else {
                0
            };
            return Ok((report, status));
        }
        Command::AbandonOrphan {
            atom,
            expect_receipt,
        } => {
            live::abandon_orphan(&env, &root, &mut ledger, atom, expect_receipt)?;
            return Ok((json!({"abandoned":atom}), 0));
        }
        Command::Confirm {
            atom,
            outcome,
            expect_intent,
        } => {
            live::confirm(&env, &root, &mut ledger, atom, outcome, expect_intent)?;
            return Ok((json!({"confirmed":atom,"outcome":outcome}), 0));
        }
        Command::SwitchWriter { .. } => return Err(err("E_COMMAND", &path)),
        Command::MigrateDoter { unit, .. } => std::slice::from_ref(unit),
        Command::Adopt { units, .. } => units,
        Command::Feature { .. } | Command::Describe { features: true, .. } => {
            if let Command::Feature { operation } = cmd {
                use super::FeatureOp;
                let names = match operation {
                    FeatureOp::Enable { names } | FeatureOp::Disable { names } => names,
                };
                for n in names {
                    if root.features.required.contains(n) {
                        if matches!(operation, FeatureOp::Disable { .. }) {
                            return Err(err("E_FEATURE_REQUIRED", &path));
                        }
                        continue;
                    }
                    if !root.features.optional.contains(n) {
                        return Err(err("E_FEATURE_UNKNOWN", &path));
                    }
                    match operation {
                        FeatureOp::Enable { .. } => ledger.enabled_features.insert(n.clone()),
                        FeatureOp::Disable { .. } => ledger.enabled_features.remove(n),
                    };
                }
                save(&env, &root.repo_id, &ledger)?;
            }
            return Ok((
                json!({"required":root.features.required,"optional":root.features.optional,"enabled":root.features.required.union(&ledger.enabled_features).collect::<Vec<_>>()}),
                0,
            ));
        }
        Command::Sync { units }
        | Command::Plan { units }
        | Command::Status { units }
        | Command::Apply { units, .. }
        | Command::Pull { units, .. }
        | Command::PullDiff { units, .. } => units,
        Command::Schema { .. }
        | Command::Skill
        | Command::Validate
        | Command::Watch { .. }
        | Command::Describe {
            features: false, ..
        } => {
            return Err(err("E_COMMAND", &path));
        }
    };
    let (rows, groups, issues) = compile_files(&env, &root, &ledger, &others, selection)?;
    if !issues.is_empty() {
        let status = if issues.iter().any(|e| e.error.2 == 1) {
            1
        } else {
            3
        };
        let blocked = issues
            .iter()
            .map(|i| json!({"code":i.error.0,"file":i.error.1,"unit":i.unit,"resource":i.resource}))
            .collect::<Vec<_>>();
        return Ok((
            json!({"code":blocked[0]["code"],"file":blocked[0]["file"],"blocked":blocked}),
            status,
        ));
    }
    if matches!(cmd, Command::MigrateDoter { .. } | Command::Adopt { .. }) {
        return control::baselines(cmd, &env, &root, &mut ledger, &rows, &groups);
    }
    if matches!(cmd, Command::Pull { .. } | Command::PullDiff { .. }) {
        let (write, only, expect) = match cmd {
            Command::Pull {
                only_drift,
                expect_plan,
                ..
            } => (true, *only_drift, expect_plan.as_deref()),
            Command::PullDiff { only_drift, .. } => (false, *only_drift, None),
            _ => unreachable!(),
        };
        let (mut report, code) = reverse::run(
            &env,
            &root,
            &mut ledger,
            &others,
            selection,
            &rows,
            &groups,
            write,
            only,
            expect,
        )?;
        if matches!(cli.command, Command::Watch { .. }) {
            report["watch_targets"] = json!(live::watch_targets(&env, &root, &ledger, selection)?);
        }
        return Ok((report, code));
    }
    let shared_paths = control::shared_paths(&groups)?;
    let mut live = live::preflight(
        &env,
        &root,
        &ledger,
        &others,
        selection,
        &rows,
        &shared_paths,
        &groups.projected_hashes(),
    )?;
    if let Some(only) = &env.only
        && live.retain_only(only) == 0
        && rows.is_empty()
        && shared_paths.is_empty()
    {
        return Err(err("E_ATOM_UNKNOWN", &env.repo));
    }
    if matches!(
        cmd,
        Command::Apply { .. } | Command::Plan { .. } | Command::Sync { .. }
    ) {
        live.check_processes()?;
        control::process_check(&rows)?;
        for u in groups.pending_units() {
            if let Some(dir) = root.units.get(u) {
                let path = env.repo.join(dir).join("unit.toml");
                let unit: Unit = manifest(&env.repo, &path)?;
                control::check_process_names(
                    &unit.unit.conflict_processes.into_iter().collect(),
                    &path,
                )?;
            }
        }
    }
    let key = json!([
        &root.repo_id,
        &env.repo,
        &env.state,
        selection,
        &rows,
        &groups,
        &live
    ]);
    if let Command::Sync { units } = cmd {
        let (up, status) = reverse::run(
            &env,
            &root,
            &mut ledger,
            &others,
            selection,
            &rows,
            &groups,
            false,
            false,
            None,
        )?;
        if status != 0 {
            return Ok((up, status));
        }
        if live.sync_blocked(&up) || control::sync_blocked(&rows, &groups, &up) {
            return Ok((
                json!({"files":rows,"shared":groups,"live":live,"pull":up}),
                3,
            ));
        }
        let expected = up["plan_digest"]
            .as_str()
            .ok_or_else(|| err("E_PLAN", &env.repo))?;
        let (pulled, status) = reverse::run(
            &env,
            &root,
            &mut ledger,
            &others,
            selection,
            &rows,
            &groups,
            true,
            false,
            Some(expected),
        )?;
        if status != 0 {
            return Ok((pulled, status));
        }
        let result = run_inner(
            cli,
            &Command::Apply {
                units: units.clone(),
                expect_plan: None,
            },
            true,
        );
        return match result {
            Ok((applied, code)) => Ok((
                json!({"pull":pulled,"apply":applied}),
                if code == 0 { 0 } else { 1 },
            )),
            Err(Diagnostic(code, file, _)) => {
                Ok((json!({"pull":pulled,"code":code,"file":file}), 1))
            }
        };
    }
    let plan = digest(key.to_string().as_bytes());
    let report = json!({"plan_digest":plan,"files":rows,"shared":groups,"live":live,"worktree_mismatch":mismatch});
    if live.blocked() || groups.blocked() || rows.iter().any(|r| r.action.starts_with("E_")) {
        return Ok((report, 3));
    }
    if !write {
        return Ok((
            report,
            u8::from(
                matches!(cmd, Command::Status { .. })
                    && (live.pending()
                        || groups.pending()
                        || rows.iter().any(|r| {
                            matches!(
                                r.action,
                                "publish" | "prune" | "inspect_privileged" | "replace_privileged"
                            )
                        })),
            ) * 2,
        ));
    }
    if let Command::Apply {
        expect_plan: Some(expected),
        ..
    } = cmd
        && expected != &plan
    {
        return Err(err("E_PLAN_CHANGED", &env.repo));
    }
    let _shared_locks = groups.locks()?;
    // Once every participating application lock is held, validate the approved
    // managed projections again before reserving claims or dispatching any file.
    if groups.changed() {
        let (fresh_rows, fresh_groups) = preflight(&env, &root, &ledger, &others, selection)?;
        if json!([
            &root.repo_id,
            &env.repo,
            &env.state,
            selection,
            &fresh_rows,
            &fresh_groups,
            &live
        ]) != key
        {
            return Err(err("E_PLAN_CHANGED", &env.repo));
        }
    }
    let inspections = rows
        .iter()
        .filter(|r| r.action == "inspect_privileged")
        .collect::<Vec<_>>();
    let mut privileged = vec![];
    for r in &inspections {
        privileged.push(situ_elevation::Operation::InspectPrivateFile {
            path: worker_path(&r.target)?,
        });
    }
    for r in rows
        .iter()
        .filter(|r| r.elevate && matches!(r.action, "publish" | "replace_privileged"))
    {
        let path = worker_path(&r.target)?;
        let bytes = r.payload.clone();
        privileged.push(if r.action == "replace_privileged" {
            situ_elevation::Operation::ReplacePrivateFile {
                path,
                bytes,
                expected_blake3: *blake3::Hash::from_hex(r.base.as_deref().unwrap_or(""))
                    .map_err(|_| err("E_LEDGER", &r.target))?
                    .as_bytes(),
            }
        } else {
            situ_elevation::Operation::CreatePrivateFile { path, bytes }
        });
    }
    privileged.extend(groups.privileged()?);
    #[cfg(windows)]
    privileged.extend(live.machine_operations(&mut ledger)?);
    let mut worker = if privileged.is_empty() {
        None
    } else {
        if cli.json_events {
            super::event("authenticating", json!({}));
        }
        Some(
            situ_elevation::Session::authorize(privileged, env.isolated).map_err(|cause| {
                if cli.json_events {
                    let (stage, os_error) = situ_elevation::authorization_failure(&cause);
                    super::event(
                        "authorization_failed",
                        json!({ "stage": stage, "os_error": os_error }),
                    );
                }
                err("E_ELEVATION_DENIED", &env.repo)
            })?,
        )
    };
    for row in inspections {
        let state = worker
            .as_mut()
            .ok_or_else(|| err("E_ELEVATION_REQUIRED", &row.target))?
            .apply_next()
            .map_err(|_| err("E_ELEVATION_READ", &row.target))?;
        if !matches!(state,situ_elevation::FileState::PrivateFile{blake3,..} if blake3::Hash::from_bytes(blake3).to_hex().as_str()==row.desired)
        {
            return Err(err("E_PRIVILEGED_REPLAN", &row.target));
        }
    }
    if live.changed() || groups.changed() || rows.iter().any(|r| r.action != "ok") {
        live.reserve(&mut ledger);
        groups.reserve(&mut ledger);
        for r in &rows {
            ledger.files.entry(r.target.clone()).or_insert(Atom {
                unit: r.unit.clone(),
                kind: r.kind,
                on_remove: r.on_remove,
                base: None,
            });
        }
        save(&env, &root.repo_id, &ledger)?;
    }
    let mut completed = Vec::new();
    let mut backups = vec![];
    let mut backup_run = None;
    if cli.json_events {
        super::event("applying", json!({"stage":"files"}));
    }
    let mut failed_unit = None;
    let outcome = (|| -> R<()> {
        for r in rows.iter().filter(|r| r.action != "ok") {
            failed_unit = Some(r.target.clone());
            let mut apply = || -> R<()> {
                let p = &r.target;
                if matches!(r.action, "release" | "inspect_privileged") {
                    return Ok(());
                }
                if r.elevate && matches!(r.action, "publish" | "replace_privileged") {
                    // The worker checks the expected absent entry and verifies content/mode
                    // before acknowledging. A lost reply is not a successful publication.
                    let result = worker
                        .as_mut()
                        .ok_or_else(|| err("E_ELEVATION_REQUIRED", p))?
                        .apply_next()
                        .map_err(|_| err("E_ELEVATED_OUTCOME_UNKNOWN", p))?;
                    if !matches!(result,situ_elevation::FileState::PrivateFile{blake3,..} if blake3::Hash::from_bytes(blake3).to_hex().as_str()==r.desired)
                    {
                        return Err(err("E_VERIFY", p));
                    }
                    return Ok(());
                }
                if disk(situ_pal::entry(p), p)? != *p
                    || control::local_mode(p, r.mode)? != r.prior_mode
                    || current(
                        p,
                        if r.materialize.is_some() {
                            Kind::Link
                        } else {
                            r.kind
                        },
                    )?
                    .as_ref()
                    .map(|b| digest(b))
                        != r.local
                {
                    return Err(err("E_TARGET_CHANGED", p));
                }
                if r.action == "prune" {
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        let attr = disk(fs::symlink_metadata(p), p)?.file_attributes();
                        if r.kind == Kind::Link && attr & 0x410 == 0x410 {
                            disk(fs::remove_dir(p), p)?
                        } else {
                            disk(fs::remove_file(p), p)?
                        }
                    }
                    #[cfg(not(windows))]
                    disk(fs::remove_file(p), p)?;
                    if metadata(p)?.is_some() {
                        return Err(err("E_VERIFY", p));
                    }
                    return disk(
                        situ_pal::sync_parent(p.parent().ok_or_else(|| err("E_TARGET", p))?),
                        p,
                    );
                }
                if r.action == "publish" {
                    let parent = p.parent().ok_or_else(|| err("E_TARGET", p))?;
                    directory(parent, true)?;
                    let exists = r.local.is_some();
                    match r.kind {
                        Kind::Link => {
                            #[cfg(windows)]
                            if r.junction {
                                disk(situ_pal::publish_junction(&r.source, p, exists), p)?;
                            } else {
                                disk(situ_pal::publish_link(&r.source, p, exists), p)?;
                            }
                            #[cfg(not(windows))]
                            disk(situ_pal::publish_link(&r.source, p, exists), p)?;
                        }
                        Kind::File if r.materialize.is_some() => disk(
                            situ_pal::publish_materialized(
                                p,
                                r.materialize
                                    .as_ref()
                                    .ok_or_else(|| err("E_TARGET_CHANGED", p))?,
                                &r.payload,
                                control::permissions(r.mode, None),
                            ),
                            p,
                        )?,
                        Kind::File => {
                            let m = metadata(p)?;
                            if m.is_some() && disk(situ_pal::file_identity(p), p)?.1 > 1 {
                                return Err(err("E_TARGET_HARDLINK", p));
                            }
                            if r.backup && exists {
                                backups.push(control::backup(&env, r, &mut backup_run)?);
                            }
                            let permissions = if r.mode == Some(0o600) {
                                None
                            } else {
                                control::permissions(r.mode, m)
                            };
                            if exists {
                                let before = disk(fs::read(p), p)?;
                                if Some(digest(&before)) != r.local {
                                    return Err(err("E_TARGET_CHANGED", p));
                                }
                                disk(
                                    situ_pal::publish_checked(p, &r.payload, permissions, &before),
                                    p,
                                )?;
                            } else {
                                disk(situ_pal::publish(p, &r.payload, false, permissions), p)?;
                            }
                        }
                    }
                }
                if control::local_mode(p, r.mode)? != r.mode
                    || current(p, r.kind)?.as_ref().map(|b| digest(b)).as_ref() != Some(&r.desired)
                {
                    return Err(err("E_VERIFY", p));
                }
                Ok(())
            };
            apply()?;
            if matches!(r.action, "release" | "prune") {
                ledger.files.remove(&r.target);
            } else {
                let a = ledger
                    .files
                    .get_mut(&r.target)
                    .ok_or_else(|| err("E_LEDGER", &r.target))?;
                a.kind = r.kind;
                a.base = Some(r.desired.clone());
                a.on_remove = r.on_remove;
            }
            save(&env, &root.repo_id, &ledger)?;
            completed.push(r.target.clone());
        }
        if cli.json_events {
            super::event("verifying", json!({"completed":completed}));
        }
        failed_unit = None;
        groups.commit(
            &env,
            &root.repo_id,
            &mut ledger,
            &mut completed,
            worker.as_mut(),
        )?;
        live.commit(
            &env,
            &root,
            &mut ledger,
            &mut completed,
            &groups,
            #[cfg(windows)]
            worker.as_mut(),
        )
    })();
    let live_results = live.results();
    let mut items = live_results["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let failed = failed_unit
        .as_deref()
        .or_else(|| outcome.as_ref().err().map(|e| e.1.as_path()));
    let terminal = |s: &str, p: &Path| {
        if !completed.iter().any(|c| c == p) {
            if failed == Some(p) {
                "failed"
            } else {
                "not_run"
            }
        } else {
            match s {
                "publish" | "replace_privileged" => "applied",
                "prune" => "pruned",
                "release" | "forget" => "released",
                _ => "recorded",
            }
        }
    };
    for r in &rows {
        if r.action != "ok" {
            items.push(json!({"unit":r.unit,"target":r.target,"status":terminal(r.action,&r.target),"resource":r.resource}));
        }
    }
    for (p, g) in serde_json::to_value(&groups)
        .ok()
        .as_ref()
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        {
            for op in g["atoms"].as_object().into_iter().flat_map(|a| a.values()) {
                if op["action"] != "ok" {
                    items.push(json!({"unit":op["unit"],"target":p,"id":op["id"],"status":terminal(op["action"].as_str().unwrap_or(""),Path::new(p)),"resource":op["resource"]}));
                }
            }
        }
    }
    let mut out = json!({"completed":completed,"items":items,"warnings":live_results["warnings"],"backups":backups,"plan_digest":plan});
    if let Err(Diagnostic(code, p, _)) = outcome {
        out["code"] = json!(code);
        out["file"] = json!(p);
        return Ok((out, 1));
    }
    Ok((out, 0))
}
