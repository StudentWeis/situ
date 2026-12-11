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
    Diagnostic(code, p.into(), 3, None)
}
fn io_kind_name(kind: io::ErrorKind) -> &'static str {
    use io::ErrorKind::*;
    match kind {
        NotFound => "not_found",
        PermissionDenied => "permission_denied",
        AlreadyExists => "already_exists",
        WouldBlock => "would_block",
        InvalidInput => "invalid_input",
        InvalidData => "invalid_data",
        TimedOut => "timed_out",
        Interrupted => "interrupted",
        Unsupported => "unsupported",
        UnexpectedEof => "unexpected_eof",
        OutOfMemory => "out_of_memory",
        _ => "other",
    }
}
fn disk<T>(v: io::Result<T>, p: &Path) -> R<T> {
    v.map_err(|e| {
        let msg = e.to_string();
        for (code, status) in [
            ("E_TARGET_CHANGED", 3),
            ("E_TARGET_HARDLINK", 3),
            ("E_TARGET_TYPE", 3),
            ("E_OWNER_CONFLICT", 3),
            ("E_SHARED_LOCK_REQUIRED", 3),
            ("E_SHARED_LOCK_BUSY", 3),
            ("E_SHARED_LOCK_CHANGED", 3),
            ("E_WIN_SYMLINK_PRIVILEGE", 3),
            ("E_TARGET_LOCKED", 1),
            ("E_TARGET_ACL", 1),
            ("E_TARGET_IDENTITY", 1),
            ("E_WIN_JUNCTION", 1),
            ("E_PROCESS_PROBE", 1),
            ("E_PROCESS_TIMEOUT", 1),
        ] {
            if msg.starts_with(code) {
                return Diagnostic(code, p.into(), status, None);
            }
        }
        Diagnostic("E_IO", p.into(), 1, Some(io_kind_name(e.kind())))
    })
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
    #[serde(default)]
    arch: Vec<String>,
    feature: Option<String>,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    not_feature: Option<String>,
}
impl Condition {
    fn validate_static(&self, root: &Root, p: &Path) -> R<()> {
        if self
            .os
            .iter()
            .any(|o| !matches!(o.as_str(), "macos" | "linux" | "windows" | "unix"))
        {
            return Err(err("E_PLATFORM", p));
        }
        if self.arch.iter().any(|a| {
            !matches!(
                a.as_str(),
                "x86_64" | "aarch64" | "x86" | "arm" | "riscv64" | "powerpc64" | "s390x"
            )
        }) {
            return Err(err("E_PLATFORM", p));
        }
        for f in self
            .feature
            .iter()
            .chain(&self.features)
            .chain(&self.not_feature)
        {
            if !root.features.optional.contains(f) && !root.features.required.contains(f) {
                return Err(err("E_FEATURE_UNKNOWN", p));
            }
        }
        Ok(())
    }
    fn enabled(&self, root: &Root, ledger: &Ledger, p: &Path) -> R<bool> {
        self.validate_static(root, p)?;
        let platform = self.os.is_empty()
            || self
                .os
                .iter()
                .any(|o| o == std::env::consts::OS || (o == "unix" && cfg!(unix)));
        let arch_ok = self.arch.is_empty() || self.arch.iter().any(|a| a == std::env::consts::ARCH);
        let is_on = |f: &String| {
            root.features.required.contains(f)
                || ledger.enabled_features.contains(f)
                || root.transient_features.contains(f)
        };
        let required_ok = self.feature.iter().chain(&self.features).all(is_on);
        let negated_ok = self.not_feature.as_ref().is_none_or(|f| !is_on(f));
        Ok(platform && arch_ok && required_ok && negated_ok)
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_profile: Option<String>,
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
        let home = match metadata(&home)? {
            Some(_) => disk(home.canonicalize(), &home)?,
            None => disk(situ_pal::entry(&home), &home)?,
        };
        if metadata(&home)?.is_some_and(|m| !m.is_dir()) {
            return Err(err("E_HOME", &home));
        }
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
    f.try_lock()
        .map_err(|_| Diagnostic("E_LOCKED", p, 1, None))?;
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
    backup: bool,
    #[serde(skip)]
    private: bool,
    #[serde(skip)]
    sensitive: bool,
    conflict_processes: Vec<String>,
}
impl Row {
    fn diff_entry(&self) -> Option<Value> {
        if !matches!(self.action, "publish" | "prune") {
            return None;
        }
        if self.sensitive || self.private {
            return Some(json!({"target": self.target, "redacted": true}));
        }
        match self.kind {
            Kind::Link => {
                let current_target = fs::read_link(&self.target).ok();
                Some(json!({
                    "target": self.target,
                    "kind": "link",
                    "from": current_target,
                    "to": if self.action == "prune" { Value::Null } else { json!(self.source) }
                }))
            }
            Kind::File => {
                let before = if self.materialize.is_none() && self.local.is_some() {
                    fs::read(&self.target)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let after = if self.action == "prune" {
                    String::new()
                } else {
                    match std::str::from_utf8(&self.payload) {
                        Ok(s) => s.to_owned(),
                        Err(_) => {
                            return Some(json!({"target": self.target, "binary": true}));
                        }
                    }
                };
                situ_core::diff::unified(
                    &format!("local:{}", self.target.display()),
                    &format!("planned:{}", self.target.display()),
                    &before,
                    &after,
                    3,
                )
                .map(|unified| json!({"target": self.target, "unified": unified}))
            }
        }
    }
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
                    let direction = match r.direction.as_deref() {
                        Some(d) => d,
                        None if r.kind == Kind::Link => "one_way",
                        None => root.defaults.direction.as_deref().unwrap_or("one_way"),
                    };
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
                        if r.kind == Kind::File
                            && materialize.is_none()
                            && env.isolated
                            && metadata(&p)?.is_some_and(|m| m.is_symlink())
                        {
                            return Err(err("E_ISOLATED_WRITE_ESCAPE", &p));
                        }
                        let local = current(
                            &p,
                            if materialize.is_some() {
                                Kind::Link
                            } else {
                                r.kind
                            },
                        )?;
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
                        let prior_mode = control::local_mode(&p, mode)?;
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
                            resource: Some(index),
                            unit: name.clone(),
                            on_remove,
                            mode,
                            prior_mode,
                            pull_source,
                            backup: r.backup && !r.sensitive && !r.private && materialize.is_none(),
                            private: r.private,
                            sensitive: r.sensitive,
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
            resource: None,
            target: p.clone(),
            kind: a.kind,
            source: PathBuf::new(),
            mode: None,
            prior_mode: None,
            pull_source: false,
            backup: false,
            private: false,
            sensitive: false,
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

pub(super) use diagnostics::{clear_reads, parse_manifest, report};
pub(super) fn schema(kind: ManifestKind) -> Value {
    match kind {
        ManifestKind::Protocol => situ_protocol::schema(),
        ManifestKind::Unit => json!(schemars::schema_for!(Unit)),
        ManifestKind::Root => json!(schemars::schema_for!(Root)),
    }
}
pub(super) fn validate(repo: &Path) -> R<(Value, u8)> {
    diagnostics::clear_reads();
    let repo = disk(repo.canonicalize(), repo)?;
    let path = repo.join("situ.toml");
    let root: Root = manifest(&repo, &path)?;
    let mut issues = vec![];
    if !valid_id(&root.repo_id) {
        issues.push(json!({"code":"E_REPO_ID","file":path}));
    }
    if root
        .defaults
        .direction
        .as_deref()
        .is_some_and(|d| !matches!(d, "one_way" | "two_way"))
    {
        issues.push(json!({"code":"E_DIRECTION_UNSUPPORTED","file":path}));
    }
    if !root.features.required.is_disjoint(&root.features.optional) {
        issues.push(json!({"code":"E_FEATURE_DUPLICATE","file":path}));
    }
    for profile in root.profiles.values() {
        for f in &profile.features {
            if !root.features.optional.contains(f) && !root.features.required.contains(f) {
                issues.push(json!({"code":"E_FEATURE_UNKNOWN","file":path}));
            }
        }
    }
    let mut seen_targets: BTreeSet<String> = BTreeSet::new();
    for (name, dir) in &root.units {
        let unit_dir = repo.join(dir);
        let path = unit_dir.join("unit.toml");
        match manifest::<Unit>(&repo, &path) {
            Err(Diagnostic(code, file, _, _)) => issues.push(json!({"code":code,"file":file})),
            Ok(unit) => {
                if unit.unit.name != *name {
                    issues.push(json!({"code":"E_UNIT_NAME","file":path}));
                }
                if let Err(Diagnostic(code, _, _, _)) = unit.unit.when.validate_static(&root, &path)
                {
                    issues.push(json!({"code":code,"file":path}));
                }
                for (i, r) in unit.resources.iter().enumerate() {
                    let mut push_err = |code: &'static str| {
                        issues.push(json!({"code":code,"file":path,"resource":i}));
                    };
                    match r {
                        shared::Declaration::Fragment(f) => {
                            if let Some(code) = f.static_error() {
                                push_err(code);
                            }
                            if let Err(Diagnostic(code, _, _, _)) =
                                f.condition().validate_static(&root, &path)
                            {
                                push_err(code);
                            }
                            if let Err(Diagnostic(code, _, _, _)) =
                                f.target_spec().validate_static(&path)
                            {
                                push_err(code);
                            }
                        }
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
                                || (r.source.is_some() && r.target.is_none())
                            {
                                push_err("E_RESOURCE_SOURCE");
                                continue;
                            }
                            if let Err(Diagnostic(code, _, _, _)) =
                                r.when.validate_static(&root, &path)
                            {
                                push_err(code);
                            }
                            if let Some(dir_str) = &r.direction
                                && (!matches!(dir_str.as_str(), "one_way" | "two_way")
                                    || (r.kind == Kind::Link && dir_str == "two_way"))
                            {
                                push_err("E_DIRECTION");
                            }
                            if let Err(Diagnostic(code, _, _, _)) =
                                control::requested_mode(r, &path)
                            {
                                push_err(code);
                            }
                            if let Some(w) = &r.windows_dir_link
                                && (r.kind != Kind::Link || w != "junction")
                            {
                                push_err("E_LINK_POLICY");
                            }
                            if let Some(t) = r.target.as_ref().or(r.target_dir.as_ref()) {
                                if let Err(Diagnostic(code, _, _, _)) = t.validate_static(&path) {
                                    push_err(code);
                                } else if r.when.os.is_empty()
                                    && r.when.arch.is_empty()
                                    && r.when.feature.is_none()
                                    && r.when.features.is_empty()
                                    && r.when.not_feature.is_none()
                                    && unit.unit.when.os.is_empty()
                                    && unit.unit.when.arch.is_empty()
                                    && unit.unit.when.feature.is_none()
                                    && unit.unit.when.features.is_empty()
                                    && unit.unit.when.not_feature.is_none()
                                    && let Some(lit) = t.static_literal()
                                    && !seen_targets.insert(lit.to_owned())
                                {
                                    push_err("E_OWNER_CONFLICT");
                                }
                            }
                            if let Some(src) = r.source.as_ref().or(r.template.as_ref())
                                && !src.contains("${")
                            {
                                let raw = unit_dir.join(src);
                                match raw.canonicalize() {
                                    Ok(real) if !real.starts_with(&repo) => {
                                        push_err("E_SOURCE_ESCAPE")
                                    }
                                    Ok(real) if r.kind == Kind::File && !real.is_file() => {
                                        push_err("E_SOURCE_TYPE")
                                    }
                                    Ok(_) => {}
                                    Err(_) => push_err("E_SOURCE_TYPE"),
                                }
                            }
                        }
                    }
                }
                for s in &unit.stores {
                    if let Err(Diagnostic(code, _, _, _)) = s.validate_static(&root, &path) {
                        issues.push(json!({"code":code,"file":path}));
                    }
                }
                for e in &unit.effects {
                    if let Err(Diagnostic(code, _, _, _)) = e.validate_static(&root, &path) {
                        issues.push(json!({"code":code,"file":path}));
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
    if !already_locked {
        diagnostics::clear_reads();
    }
    let mut env = Env::load(cli)?;
    let write = matches!(
        cmd,
        Command::Apply { .. }
            | Command::Pull { .. }
            | Command::Sync { plan: false, .. }
            | Command::Feature { .. }
            | Command::Profile {
                operation: super::ProfileOp::Set { .. } | super::ProfileOp::Clear
            }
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
    let mut others = ledgers(&env)?;
    let mut ledger = others.remove(&root.repo_id).unwrap_or_else(|| Ledger {
        schema_version: 1,
        live: Default::default(),
        enabled_features: BTreeSet::new(),
        active_profile: None,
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
    if let Command::Profile { operation } = cmd {
        use super::ProfileOp;
        match operation {
            ProfileOp::Set { name } => {
                if !root.profiles.contains_key(name) {
                    return Err(err("E_PROFILE_UNKNOWN", &path));
                }
                ledger.active_profile = Some(name.clone());
                save(&env, &root.repo_id, &ledger)?;
            }
            ProfileOp::Clear => {
                ledger.active_profile = None;
                save(&env, &root.repo_id, &ledger)?;
            }
            ProfileOp::Show => {}
        }
        return Ok((
            json!({
                "active_profile": ledger.active_profile,
                "available": root.profiles.keys().collect::<Vec<_>>()
            }),
            0,
        ));
    }
    env.vars = root.vars.clone();
    let effective_profile = cli.profile.as_deref().or(ledger.active_profile.as_deref());
    if let Some(p) = effective_profile {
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
                super::PluginOp::Clean { prune_missing } => {
                    let repos = others
                        .values()
                        .map(|l| l.writer_worktree.clone())
                        .chain(std::iter::once(env.repo.clone()))
                        .collect::<Vec<_>>();
                    json!({"removed":cache.clean_with_options(&repos, *prune_missing).map_err(|_|err("E_PLUGIN_CLEAN",&env.repo))?})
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
        Command::Sync { units, .. }
        | Command::Plan { units, .. }
        | Command::Status { units }
        | Command::Apply { units, .. }
        | Command::Pull { units, .. }
        | Command::PullDiff { units, .. } => units,
        Command::Schema { .. }
        | Command::Skill
        | Command::Validate
        | Command::Init { .. }
        | Command::Completions { .. }
        | Command::Profile { .. }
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
        let (write, only, expect, include_diffs) = match cmd {
            Command::Pull {
                only_drift,
                expect_plan,
                ..
            } => (true, *only_drift, expect_plan.as_deref(), false),
            Command::PullDiff {
                only_drift, diff, ..
            } => (false, *only_drift, None, *diff),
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
            include_diffs,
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
    if let Command::Sync {
        plan,
        diff,
        expect_plan,
        units,
    } = cmd
    {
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
            *diff,
        )?;
        let sync_plan = digest(
            json!(["sync", &key, &up["plan_digest"]])
                .to_string()
                .as_bytes(),
        );
        let forward_blocked = live.sync_blocked(&up) || control::sync_blocked(&rows, &groups, &up);
        let mut preview = json!({
            "plan_digest": sync_plan,
            "files": rows,
            "shared": groups,
            "live": live,
            "pull": up,
            "worktree_mismatch": mismatch,
        });
        if *diff {
            let mut diffs: Vec<Value> = rows.iter().filter_map(Row::diff_entry).collect();
            diffs.extend(groups.diffs()?);
            if let Some(up_diffs) = preview["pull"]["diffs"].as_array() {
                diffs.extend(up_diffs.iter().cloned());
            }
            preview["diffs"] = json!(diffs);
        }
        if *plan {
            let code = if status != 0 || forward_blocked {
                if status == 1 { 1 } else { 3 }
            } else {
                0
            };
            return Ok((preview, code));
        }
        if status != 0 {
            return Ok((preview["pull"].take(), status));
        }
        if forward_blocked {
            return Ok((preview, 3));
        }
        if expect_plan.as_deref().is_some_and(|e| e != sync_plan) {
            return Err(err("E_PLAN_CHANGED", &env.repo));
        }
        let expected = preview["pull"]["plan_digest"]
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
            false,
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
                json!({"plan_digest":sync_plan,"pull":pulled,"apply":applied}),
                if code == 0 { 0 } else { 1 },
            )),
            Err(Diagnostic(code, file, _, io_kind)) => {
                let mut out =
                    json!({"plan_digest":sync_plan,"pull":pulled,"code":code,"file":file});
                if let Some(k) = io_kind {
                    out["io_kind"] = json!(k);
                }
                Ok((out, 1))
            }
        };
    }
    let plan = digest(key.to_string().as_bytes());
    let mut report = json!({"plan_digest":plan,"files":rows,"shared":groups,"live":live,"worktree_mismatch":mismatch});
    if matches!(cmd, Command::Plan { diff: true, .. }) {
        let mut diffs: Vec<Value> = rows.iter().filter_map(Row::diff_entry).collect();
        diffs.extend(groups.diffs()?);
        report["diffs"] = json!(diffs);
    }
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
                        || rows.iter().any(|r| matches!(r.action, "publish" | "prune"))),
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
        // Tear down removed services and store keys before deleting file definitions they anchor on.
        live.commit_removals(
            &["activate", "stores"],
            &env,
            &root,
            &mut ledger,
            &mut completed,
        )?;
        for r in rows.iter().filter(|r| r.action != "ok") {
            failed_unit = Some(r.target.clone());
            let mut apply = || -> R<()> {
                let p = &r.target;
                if r.action == "release" {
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
                    disk(situ_pal::remove_entry(p, r.kind == Kind::Link), p)?;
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
                                control::publish_mode(r.mode, None, r.private),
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
                            let publish_mode = control::publish_mode(r.mode, m, r.private);
                            if exists {
                                let before = disk(fs::read(p), p)?;
                                if Some(digest(&before)) != r.local {
                                    return Err(err("E_TARGET_CHANGED", p));
                                }
                                disk(
                                    situ_pal::publish_checked(p, &r.payload, publish_mode, &before),
                                    p,
                                )?;
                            } else {
                                disk(situ_pal::publish(p, &r.payload, false, publish_mode), p)?;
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
            &mut backups,
            &mut backup_run,
        )?;
        live.commit_removals(&["files"], &env, &root, &mut ledger, &mut completed)?;
        live.commit_jobs(&env, &root, &mut ledger, &mut completed, &groups)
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
                "publish" => "applied",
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
    if let Err(Diagnostic(code, p, _, io_kind)) = outcome {
        out["code"] = json!(code);
        out["file"] = json!(p);
        if let Some(k) = io_kind {
            out["io_kind"] = json!(k);
        }
        return Ok((out, 1));
    }
    Ok((out, 0))
}
