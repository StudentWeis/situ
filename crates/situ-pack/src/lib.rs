//! Offline snapshots and explicit Git package management. Only sync/update may fetch.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_FILES: usize = 8192;
const FETCH_TIMEOUT: Duration = Duration::from_secs(120);

/// Immutable, bounded input. Lua evaluates these exact bytes, never a second file read.
#[derive(Default)]
pub struct Snapshot {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    bytes: usize,
    entries: usize,
}
impl Snapshot {
    pub fn read(root: &Path) -> Result<Self> {
        directory(root)?;
        let mut this = Self::default();
        this.visit(root, "", 0)?;
        Ok(this)
    }
    fn visit(&mut self, root: &Path, prefix: &str, depth: usize) -> Result<()> {
        ensure!(depth < 64, "plugin directory too deep");
        for e in fs::read_dir(root)? {
            let e = e?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 plugin path"))?;
            valid_name(&name)?;
            self.entries += 1;
            ensure!(self.entries <= MAX_FILES, "too many pack entries");
            let key = format!("{prefix}{name}");
            let meta = fs::symlink_metadata(e.path())?;
            ensure!(!link(&meta), "links not allowed in plugin tree");
            if meta.is_dir() {
                self.dirs.insert(key.clone());
                self.visit(&e.path(), &format!("{key}/"), depth + 1)?;
            } else {
                ensure!(meta.is_file(), "special file in plugin tree");
                let mut bytes = Vec::new();
                fs::File::open(e.path())?
                    .take((MAX_BYTES - self.bytes + 1) as u64)
                    .read_to_end(&mut bytes)?;
                self.bytes += bytes.len();
                ensure!(self.bytes <= MAX_BYTES, "plugin tree too large");
                self.files.insert(key, bytes);
            }
        }
        Ok(())
    }
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }
    pub fn digest(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("situ plugin file tree v1");
        for name in &self.dirs {
            h.update(b"D");
            h.update(&(name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
        }
        for (k, v) in &self.files {
            h.update(b"F");
            for part in [k.as_bytes(), v.as_slice()] {
                h.update(&(part.len() as u64).to_le_bytes());
                h.update(part);
            }
        }
        h.finalize().to_hex().to_string()
    }
}
pub fn tree_digest(root: &Path) -> Result<String> {
    Ok(Snapshot::read(root)?.digest())
}
fn link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        m.is_symlink()
    }
}
fn directory(p: &Path) -> Result<()> {
    let m = fs::symlink_metadata(p)?;
    ensure!(
        m.is_dir() && !link(&m),
        "not a plain directory: {}",
        p.display()
    );
    Ok(())
}
fn valid_name(name: &str) -> Result<()> {
    let n = name.to_ascii_lowercase();
    let stem = n.split('.').next().unwrap_or("");
    ensure!(
        !name.is_empty()
            && !matches!(n.as_str(), "." | ".." | ".git")
            && !name.ends_with(['.', ' '])
            && !name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*', '~'])
            && !name.chars().any(char::is_control)
            && !matches!(stem, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$")
            && !stem
                .starts_with("com")
                .then(|| &stem[3..])
                .is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit())
            && !stem
                .starts_with("lpt")
                .then(|| &stem[3..])
                .is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit()),
        "invalid pack path component"
    );
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Spec {
    pub src: String,
    pub version: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Locked {
    pub src: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub rev: String,
    pub tree_hash: String,
}
#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    pub plugins: Vec<Locked>,
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
impl Locked {
    fn rel(&self) -> Result<PathBuf> {
        ensure!(
            hex(&self.rev, 40) && hex(&self.tree_hash, 64),
            "invalid pack lock digest"
        );
        Ok(
            PathBuf::from(blake3::hash(self.src.as_bytes()).to_hex().to_string())
                .join(format!("{}-{}", self.rev, self.tree_hash)),
        )
    }
}
impl Lockfile {
    /// Read only. A missing or malformed lock is an error.
    pub fn read(repo: &Path) -> Result<Self> {
        let path = repo.join("situ-lock.json");
        let m = fs::symlink_metadata(&path)?;
        ensure!(
            m.is_file() && !link(&m) && m.len() < 4 * 1024 * 1024,
            "invalid lockfile"
        );
        let l: Self = serde_json::from_slice(&fs::read(path)?)?;
        let mut seen = BTreeSet::new();
        for p in &l.plugins {
            p.rel()?;
            ensure!(seen.insert(&p.src), "duplicate pack");
        }
        Ok(l)
    }
    /// Validate lock entries against declared specs regardless of declaration order.
    pub fn validate(&self, specs: &[Spec]) -> Result<()> {
        ensure!(
            self.plugins.len() == specs.len(),
            "manifest/lock mismatch; run plugin update"
        );
        let locked_by_src: BTreeMap<&str, &Locked> =
            self.plugins.iter().map(|p| (p.src.as_str(), p)).collect();
        let mut seen = BTreeSet::new();
        for spec in specs {
            ensure!(seen.insert(spec.src.as_str()), "duplicate plugin source");
            let Some(pin) = locked_by_src.get(spec.src.as_str()) else {
                bail!("manifest/lock mismatch; run plugin update");
            };
            if let Some(v) = &pin.version {
                ensure!(
                    v == &spec.version,
                    "manifest/lock version mismatch; run plugin update"
                );
            }
        }
        Ok(())
    }
}
fn persist<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut tmp = NamedTempFile::new_in(path.parent().context("no parent")?)?;
    serde_json::to_writer_pretty(&mut tmp, value)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}
/// Shared, write-serialized cache. All paths passed to clean must be registered repositories.
#[derive(Clone)]
pub struct Cache {
    root: PathBuf,
    isolated: Option<PathBuf>,
}
impl Cache {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("situ/plugins"),
            isolated: None,
        }
    }
    /// Use for `--home` writes. The derived data directory must be under that home.
    /// No symlink or junction can serve as a cache directory component.
    pub fn isolated(data_dir: &Path, home: &Path) -> Result<Self> {
        directory(home)?;
        let rel = data_dir
            .strip_prefix(home)
            .context("E_ISOLATED_WRITE_ESCAPE: pack cache outside home")?;
        ensure!(
            rel.components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "ambiguous cache path"
        );
        let home = home.canonicalize()?;
        Ok(Self {
            root: home.join(rel).join("situ/plugins"),
            isolated: Some(home),
        })
    }
    fn lock(&self) -> Result<fs::File> {
        let data = self.root.parent().unwrap().parent().unwrap();
        if let Some(home) = &self.isolated {
            directory(home)?;
            let mut parent = home.clone();
            for part in data.strip_prefix(home)?.components() {
                parent.push(part.as_os_str());
                match fs::create_dir(&parent) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e.into()),
                }
                directory(&parent)?;
            }
        } else {
            fs::create_dir_all(data)?;
            directory(data)?;
        }
        for d in [self.root.parent().unwrap(), &self.root] {
            match fs::create_dir(d) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            directory(d)?;
        }
        let p = self.root.join(".lock");
        if let Ok(m) = fs::symlink_metadata(&p) {
            ensure!(m.is_file() && !link(&m), "invalid cache lock");
        }
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(p)?;
        fs2::FileExt::lock_exclusive(&f)?;
        Ok(f)
    }
    /// No network, no writes. Verify entire version before returning executable bytes.
    pub fn snapshot(&self, p: &Locked) -> Result<Snapshot> {
        let dir = self.root.join(p.rel()?);
        directory(&self.root)?;
        directory(dir.parent().unwrap())?;
        let s = Snapshot::read(&dir)?;
        ensure!(s.digest() == p.tree_hash, "plugin cache digest mismatch");
        Ok(s)
    }
    pub fn update(&self, repo: &Path, specs: &[Spec]) -> Result<Lockfile> {
        self.install(repo, specs, true)
    }
    /// Populate exactly the pinned revisions, or create the initial lock if absent.
    pub fn sync(&self, repo: &Path, specs: &[Spec]) -> Result<Lockfile> {
        self.install(repo, specs, false)
    }
    fn registered(&self) -> Result<BTreeSet<PathBuf>> {
        match fs::read(self.root.join(".repositories.json")) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
            Err(e) => Err(e.into()),
        }
    }
    fn install(&self, repo: &Path, specs: &[Spec], update: bool) -> Result<Lockfile> {
        let _lock = self.lock()?;
        let repo = repo.canonicalize()?;
        let old = match fs::symlink_metadata(repo.join("situ-lock.json")) {
            Ok(_) => Some(Lockfile::read(&repo)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if !update && let Some(l) = &old {
            l.validate(specs)?;
        }
        let old_by_src: BTreeMap<&str, &Locked> = old
            .iter()
            .flat_map(|l| l.plugins.iter())
            .map(|p| (p.src.as_str(), p))
            .collect();
        let mut result = Lockfile::default();
        let mut seen = BTreeSet::new();
        for spec in specs {
            ensure!(seen.insert(&spec.src), "duplicate plugin source");
            let pin = if update {
                None
            } else {
                old_by_src.get(spec.src.as_str()).copied()
            };
            if let Some(p) = pin
                && self.root.join(p.rel()?).try_exists()?
            {
                self.snapshot(p)?;
                result.plugins.push(p.clone());
                continue;
            }
            result.plugins.push(self.fetch(spec, pin)?);
        }
        let mut registered = self.registered()?;
        registered.insert(repo.clone());
        persist(&self.root.join(".repositories.json"), &registered)?;
        if old.as_ref() != Some(&result) {
            persist(&repo.join("situ-lock.json"), &result)?;
        }
        Ok(result)
    }
    fn fetch(&self, spec: &Spec, pin: Option<&Locked>) -> Result<Locked> {
        let tmp = tempfile::tempdir_in(&self.root)?;
        let r = if Path::new(&spec.src).is_absolute() {
            git2::Repository::open(&spec.src)?
        } else {
            ensure!(
                spec.src.starts_with("https://"),
                "expected HTTPS or absolute local git source"
            );
            let started = Instant::now();
            let mut callbacks = git2::RemoteCallbacks::new();
            callbacks.credentials(|url, username, allowed| {
                if allowed.is_user_pass_plaintext()
                    && let Ok(cfg) = git2::Config::open_default()
                    && let Ok(cred) = git2::Cred::credential_helper(&cfg, url, username)
                {
                    return Ok(cred);
                }
                git2::Cred::default()
            });
            callbacks.transfer_progress(move |_| started.elapsed() <= FETCH_TIMEOUT);
            let mut fetch_opts = git2::FetchOptions::new();
            fetch_opts.remote_callbacks(callbacks);
            git2::build::RepoBuilder::new()
                .bare(true)
                .fetch_options(fetch_opts)
                .clone(&spec.src, &tmp.path().join("git"))?
        };
        let commit = if let Some(p) = pin {
            r.find_commit(git2::Oid::from_str(&p.rev)?)?
        } else if hex(&spec.version, 40) {
            r.find_commit(git2::Oid::from_str(&spec.version)?)?
        } else {
            let mut resolved = None;
            for prefix in ["refs/tags/", "refs/heads/", "refs/remotes/origin/"] {
                let name = format!("{prefix}{}", spec.version);
                ensure!(git2::Reference::is_valid_name(&name), "invalid tag/branch");
                match r.find_reference(&name) {
                    Ok(reference) => {
                        resolved = Some(reference.peel_to_commit()?);
                        break;
                    }
                    Err(e) if e.code() == git2::ErrorCode::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            resolved.context("tag, branch, or commit not found")?
        };
        let out = tmp.path().join("tree");
        fs::create_dir(&out)?;
        export(&r, &commit.tree()?, &out, 0, &mut (0, 0))?;
        let p = Locked {
            src: spec.src.clone(),
            version: Some(spec.version.clone()),
            rev: commit.id().to_string(),
            tree_hash: tree_digest(&out)?,
        };
        ensure!(
            pin.is_none_or(|old| old.src == p.src
                && old.rev == p.rev
                && old.tree_hash == p.tree_hash),
            "fetched pack differs from lock"
        );
        let dest = self.root.join(p.rel()?);
        let parent = dest.parent().unwrap();
        fs::create_dir_all(parent)?;
        directory(parent)?;
        if dest.try_exists()? {
            self.snapshot(&p)?;
        } else {
            fs::rename(out, dest)?;
        }
        Ok(p)
    }
    /// Reads *all* registered locks before removing anything. Missing registrations are not evidence of disuse.
    pub fn clean(&self, extra_repositories: &[PathBuf]) -> Result<Vec<PathBuf>> {
        self.clean_with_options(extra_repositories, false)
    }
    /// Clean unreferenced plugin snapshots. When `prune_missing` is true, registered
    /// repository paths that no longer exist on disk are dropped from `.repositories.json`.
    pub fn clean_with_options(
        &self,
        extra_repositories: &[PathBuf],
        prune_missing: bool,
    ) -> Result<Vec<PathBuf>> {
        let _lock = self.lock()?;
        let mut registered = self.registered()?;
        let mut pruned_repos = false;
        if prune_missing {
            let before = registered.len();
            registered.retain(|r| r.exists());
            pruned_repos = registered.len() != before;
        }
        let mut repos = registered.clone();
        for repo in extra_repositories {
            if !repos.contains(repo) && !repo.join("situ-lock.json").try_exists()? {
                // An existing manifest with no Git plugins needs no lockfile. A missing or
                // unreadable registered repository is not proof that its pins can be freed.
                let manifest: toml::Table =
                    toml::from_str(&fs::read_to_string(repo.join("situ.toml"))?)?;
                if manifest
                    .get("plugins")
                    .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
                {
                    continue;
                }
            }
            repos.insert(repo.clone());
        }
        let mut keep = BTreeSet::new();
        for r in repos {
            for p in Lockfile::read(&r)
                .with_context(|| format!("cannot establish live pins for {}", r.display()))?
                .plugins
            {
                keep.insert(self.root.join(p.rel()?));
            }
        }
        let mut removed = Vec::new();
        for src in fs::read_dir(&self.root)? {
            let src = src?;
            if !hex(&src.file_name().to_string_lossy(), 64) {
                continue;
            }
            directory(&src.path())?;
            for e in fs::read_dir(src.path())? {
                let e = e?;
                let n = e.file_name();
                let n = n.to_string_lossy();
                if n.split_once('-')
                    .is_some_and(|(a, b)| hex(a, 40) && hex(b, 64))
                    && !keep.contains(&e.path())
                {
                    directory(&e.path())?;
                    removed.push(e.path());
                }
            }
        }
        for p in &removed {
            fs::remove_dir_all(p)?;
        }
        if pruned_repos {
            persist(&self.root.join(".repositories.json"), &registered)?;
        }
        Ok(removed)
    }
}
fn export(
    r: &git2::Repository,
    t: &git2::Tree<'_>,
    p: &Path,
    depth: usize,
    budget: &mut (usize, usize),
) -> Result<()> {
    ensure!(depth < 64, "pack too deep");
    for e in t {
        budget.0 += 1;
        ensure!(budget.0 <= MAX_FILES, "too many pack entries");
        let name = e.name().context("non-UTF8 Git entry")?;
        valid_name(name)?;
        let dest = p.join(name);
        match e.filemode() {
            0o040000 => {
                fs::create_dir(&dest)?;
                export(r, &r.find_tree(e.id())?, &dest, depth + 1, budget)?;
            }
            0o100644 | 0o100755 => {
                let (size, kind) = r.odb()?.read_header(e.id())?;
                ensure!(kind == git2::ObjectType::Blob, "expected a Git blob");
                budget.1 = budget.1.checked_add(size).context("pack too large")?;
                ensure!(budget.1 <= MAX_BYTES, "pack too large");
                let blob = r.find_blob(e.id())?;
                let mut f = fs::File::create_new(dest)?;
                f.write_all(blob.content())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(fs::Permissions::from_mode(if e.filemode() == 0o100755 {
                        0o755
                    } else {
                        0o644
                    }))?;
                }
            }
            _ => bail!("unsupported Git entry (links/submodules are not portable plugin inputs)"),
        }
    }
    Ok(())
}
