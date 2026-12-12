use super::{Context, error};
use anyhow::{Context as _, Result, bail, ensure};
use cap_fs_ext::DirExt;
use cap_std::{ambient_authority, fs::Dir};
use mlua::{Lua, LuaSerdeExt, Table, Variadic};
use std::{
    ffi::OsString,
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

#[cfg(unix)]
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimKind {
    File,
    Tree,
    Link,
}
/// Resolved filesystem claim for the kernel's pre-dispatch ownership check.
#[derive(Debug, Clone)]
pub struct Claim {
    path: PathBuf,
    kind: ClaimKind,
}
impl Claim {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn kind(&self) -> ClaimKind {
        self.kind
    }
    pub fn resolve(kind: ClaimKind, path: &Path, isolated: Option<&[PathBuf]>) -> Result<Self> {
        let mut p = situ_pal::entry(path)?;
        check_roots(&p, isolated)?;
        if let Some(m) = present(fs::symlink_metadata(&p))? {
            if is_link(&m) {
                match kind {
                    ClaimKind::Link => {}
                    ClaimKind::Tree if isolated.is_none() => {
                        p = p.canonicalize()?;
                        ensure!(p.is_dir(), "tree link not a directory");
                    }
                    _ => bail!("E_ISOLATED_WRITE_ESCAPE: link root {}", p.display()),
                }
            } else {
                ensure!(
                    match kind {
                        ClaimKind::File => m.is_file(),
                        ClaimKind::Tree => m.is_dir(),
                        ClaimKind::Link => false,
                    },
                    "claim type mismatch"
                );
            }
        }
        Ok(Self { path: p, kind })
    }
}
fn is_link(m: &fs::Metadata) -> bool {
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
fn check_roots(p: &Path, roots: Option<&[PathBuf]>) -> Result<()> {
    if let Some(r) = roots {
        let mut ok = false;
        for root in r {
            let m = fs::symlink_metadata(root)?;
            ensure!(
                m.is_dir() && !is_link(&m),
                "E_ISOLATED_WRITE_ESCAPE: invalid allowed root"
            );
            let root = root.canonicalize()?;
            if p.starts_with(&root) && p != root {
                ok = true;
            }
        }
        ensure!(ok, "E_ISOLATED_WRITE_ESCAPE: {}", p.display());
    }
    Ok(())
}
fn present<T>(r: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn string(p: &Path) -> mlua::Result<String> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| error("non-UTF8 path"))
}
/// Interpret a plugin filesystem argument, including a portable '/' appended to a
/// canonical Windows disk or UNC path. Keep the prefix and all components for
/// the caller's normal validation; this is not canonicalization.
pub fn plugin_path(s: &str) -> std::borrow::Cow<'_, Path> {
    let path = Path::new(s);
    #[cfg(windows)]
    if s.contains('/')
        && matches!(path.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), std::path::Prefix::VerbatimDisk(_) | std::path::Prefix::VerbatimUNC(..)))
    {
        return PathBuf::from(s.replace('/', "\\")).into();
    }
    path.into()
}

pub(crate) fn reads(lua: &Lua) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.set(
        "joinpath",
        lua.create_function(|_, parts: Variadic<String>| {
            string(&parts.iter().map(|s| plugin_path(s)).collect::<PathBuf>())
        })?,
    )?;
    t.set(
        "normalize",
        lua.create_function(|_, s: String| {
            let p = plugin_path(&s);
            let mut out = PathBuf::new();
            for c in p.components() {
                match c {
                    Component::CurDir => {}
                    Component::ParentDir if out.file_name().is_some_and(|v| v != "..") => {
                        out.pop();
                    }
                    _ => out.push(c.as_os_str()),
                }
            }
            string(&out)
        })?,
    )?;
    t.set(
        "dirname",
        lua.create_function(|_, s: String| plugin_path(&s).parent().map(string).transpose())?,
    )?;
    t.set(
        "basename",
        lua.create_function(|_, s: String| {
            Ok(plugin_path(&s)
                .file_name()
                .and_then(|v| v.to_str())
                .map(str::to_owned))
        })?,
    )?;
    t.set(
        "parents",
        lua.create_function(|_, s: String| {
            plugin_path(&s)
                .ancestors()
                .skip(1)
                .map(string)
                .collect::<mlua::Result<Vec<_>>>()
        })?,
    )?;
    for follow in [false, true] {
        t.set(if follow{"stat"}else{"lstat"},lua.create_function(move|lua,p:String|{let p=plugin_path(&p);let m=present(if follow{fs::metadata(p)}else{fs::symlink_metadata(p)}).map_err(error)?;m.map(|m|lua.to_value(&serde_json::json!({"type":if is_link(&m){"link"}else if m.is_dir(){"directory"}else if m.is_file(){"file"}else{"other"},"size":m.len()}))).transpose()})?)?;
    }
    t.set(
        "readlink",
        lua.create_function(|_, p: String| {
            string(&fs::read_link(plugin_path(&p)).map_err(error)?)
        })?,
    )?;
    t.set(
        "exists",
        lua.create_function(|_, p: String| plugin_path(&p).try_exists().map_err(error))?,
    )?;
    t.set(
        "read",
        lua.create_function(|lua, p: String| {
            let p = plugin_path(&p);
            if !fs::metadata(&p).map_err(error)?.is_file() {
                return Err(error("read needs a regular file"));
            }
            let mut buf = Vec::new();
            fs::File::open(p)
                .map_err(error)?
                .take(4 * 1024 * 1024 + 1)
                .read_to_end(&mut buf)
                .map_err(error)?;
            if buf.len() > 4 * 1024 * 1024 {
                return Err(error("file too large"));
            }
            lua.create_string(&buf)
        })?,
    )?;
    t.set(
        "dir",
        lua.create_function(|_, p: String| {
            let mut v = Vec::new();
            for e in fs::read_dir(plugin_path(&p)).map_err(error)? {
                if v.len() >= 8192 {
                    return Err(error("directory too large"));
                }
                v.push(string(Path::new(&e.map_err(error)?.file_name()))?);
            }
            v.sort();
            Ok(v)
        })?,
    )?;
    t.set(
        "find",
        lua.create_function(|_, (root, name): (String, String)| {
            for (i, e) in read_walk(&plugin_path(&root)).into_iter().enumerate() {
                if i >= 8192 {
                    return Err(error("search too large"));
                }
                let e = e.map_err(error)?;
                if e.file_name() == name.as_str() {
                    return string(e.path()).map(Some);
                }
            }
            Ok(None)
        })?,
    )?;
    t.set(
        "glob",
        lua.create_function(|_, (root, pattern): (String, String)| {
            let pat = glob::Pattern::new(&pattern).map_err(error)?;
            let opt = glob::MatchOptions {
                require_literal_separator: true,
                ..Default::default()
            };
            let root = plugin_path(&root);
            let mut walk = read_walk(root.as_ref()).min_depth(1);
            let pat_path = Path::new(&pattern);
            if !pattern.contains("**")
                && pat_path
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)))
            {
                walk = walk.max_depth(pat_path.components().count().min(64));
            }
            let mut v = Vec::new();
            for (i, e) in walk.into_iter().enumerate() {
                if i >= 8192 {
                    return Err(error("glob search too large"));
                }
                let e = e.map_err(error)?;
                if pat.matches_path_with(e.relative_path(), opt) {
                    v.push(string(e.path())?);
                }
            }
            Ok(v)
        })?,
    )?;
    t.set(
        "which",
        lua.create_function(|_, s: String| {
            which::which(plugin_path(&s).as_os_str())
                .ok()
                .as_deref()
                .map(string)
                .transpose()
        })?,
    )?;
    Ok(t)
}
fn read_walk(root: &Path) -> walkdir::WalkDir {
    // Honor an explicitly selected root alias without following links inside it.
    walkdir::WalkDir::new(root)
        .follow_root_links(true)
        .follow_links(false)
        .sort_by_file_name()
        .max_depth(64)
}

#[derive(Clone)]
struct Guard {
    claims: Vec<Claim>,
    roots: Option<Vec<PathBuf>>,
}
struct Entry {
    dir: Dir,
    name: OsString,
    path: PathBuf,
}
impl Guard {
    fn at(&self, path: &str, kind: Option<ClaimKind>) -> Result<Entry> {
        let p = situ_pal::entry(&plugin_path(path))?;
        check_roots(&p, self.roots.as_deref())?;
        ensure!(
            self.claims.iter().any(|c| if c.kind == ClaimKind::Tree {
                p.starts_with(&c.path)
            } else {
                p == c.path && kind.is_none_or(|k| k == c.kind)
            }),
            "write outside granted claims: {}",
            p.display()
        );
        let parent = p.parent().context("no parent")?;
        // Open each physical component without following links. Mutate through the pinned parent,
        // not through the possibly redirected path used to compute ownership.
        let root = parent.ancestors().last().context("no root")?;
        let mut dir = Dir::open_ambient_dir(root, ambient_authority())?;
        for c in parent.strip_prefix(root)?.components() {
            let Component::Normal(c) = c else {
                bail!("invalid parent")
            };
            dir = dir.open_dir_nofollow(c)?;
        }
        Ok(Entry {
            name: p.file_name().context("no file name")?.into(),
            dir,
            path: p,
        })
    }
}
pub(crate) fn writes(lua: &Lua, t: &Table, ctx: &Context<'_>) -> mlua::Result<()> {
    let guard = Guard {
        claims: ctx.claims.clone(),
        roots: ctx.isolated_roots.clone(),
    };
    let g = guard.clone();
    t.set(
        "write_atomic",
        lua.create_function(
            move |_, (p, s): (String, mlua::String)| -> mlua::Result<()> {
                (|| -> Result<()> {
                    let e = g.at(&p, Some(ClaimKind::File))?;
                    let old = present(e.dir.symlink_metadata(&e.name))?;
                    if let Some(m) = &old {
                        ensure!(m.is_file(), "refusing non-regular target");
                        #[cfg(unix)]
                        {
                            use cap_std::fs::MetadataExt;
                            ensure!(m.nlink() == 1, "multiple hard links")
                        }
                        #[cfg(windows)]
                        {
                            use cap_fs_ext::MetadataExt;
                            ensure!(
                                e.dir.open(&e.name)?.metadata()?.nlink() == 1,
                                "multiple hard links"
                            );
                        }
                    }
                    #[cfg(windows)]
                    {
                        let mode = if old.is_some() {
                            situ_pal::PublishMode::Exact(fs::metadata(&e.path)?.permissions())
                        } else {
                            situ_pal::PublishMode::Private
                        };
                        situ_pal::publish(&e.path, &s.as_bytes(), old.is_some(), mode)?;
                        Ok(())
                    }
                    #[cfg(unix)]
                    {
                        let tmp = OsString::from(format!(".situ-{}", uuid::Uuid::new_v4()));
                        let mut opts = cap_std::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        {
                            use cap_std::fs::OpenOptionsExt;
                            opts.mode(0o600);
                        }
                        let mut f = e.dir.open_with(&tmp, &opts)?;
                        let result = (|| -> Result<()> {
                            f.write_all(&s.as_bytes())?;
                            if let Some(m) = &old {
                                f.set_permissions(m.permissions())?;
                            }
                            f.sync_all()?;
                            drop(f);
                            if let Some(before) = &old {
                                use cap_std::fs::MetadataExt;
                                let now = e.dir.symlink_metadata(&e.name)?;
                                ensure!(
                                    now.is_file()
                                        && now.nlink() == 1
                                        && now.dev() == before.dev()
                                        && now.ino() == before.ino(),
                                    "write target changed"
                                );
                                e.dir.rename(&tmp, &e.dir, &e.name)?;
                            } else {
                                if let Err(err) = e.dir.hard_link(&tmp, &e.dir, &e.name) {
                                    if matches!(
                                        err.kind(),
                                        std::io::ErrorKind::Unsupported
                                            | std::io::ErrorKind::PermissionDenied
                                    ) && present(e.dir.symlink_metadata(&e.name))?.is_none()
                                    {
                                        e.dir.rename(&tmp, &e.dir, &e.name)?;
                                    } else {
                                        return Err(err.into());
                                    }
                                }
                            }
                            Ok(())
                        })();
                        if result.is_err() || old.is_none() {
                            let _ = e.dir.remove_file(&tmp);
                        }
                        result?;
                        // Capability-directory handles can be O_PATH on Linux and cannot be
                        // fsynced directly. Open "." relative to the held directory.
                        e.dir.open(".")?.sync_all()?;
                        Ok(())
                    }
                })()
                .map_err(error)
            },
        )?,
    )?;
    let g = guard.clone();
    t.set(
        "mkdir",
        lua.create_function(move |_, p: String| {
            let e = g.at(&p, Some(ClaimKind::Tree)).map_err(error)?;
            e.dir.create_dir(e.name).map_err(error)
        })?,
    )?;
    let g = guard.clone();
    t.set(
        "mkdtemp",
        lua.create_function(move |_, parent: String| {
            let p = plugin_path(&parent).join(format!("situ-{}", uuid::Uuid::new_v4()));
            let e = g.at(&string(&p)?, Some(ClaimKind::Tree)).map_err(error)?;
            e.dir.create_dir(&e.name).map_err(error)?;
            string(&e.path)
        })?,
    )?;
    let g = guard.clone();
    t.set(
        "rm",
        lua.create_function(move |_, p: String| {
            let e = g.at(&p, None).map_err(error)?;
            let m = e.dir.symlink_metadata(&e.name).map_err(error)?;
            let kind = if m.is_symlink() {
                ClaimKind::Link
            } else if m.is_dir() {
                ClaimKind::Tree
            } else if m.is_file() {
                ClaimKind::File
            } else {
                return Err(error("special file"));
            };
            g.at(&p, Some(kind)).map_err(error)?;
            if kind == ClaimKind::Tree {
                e.dir.remove_dir(&e.name)
            } else {
                e.dir.remove_file(&e.name)
            }
            .map_err(error)
        })?,
    )?;
    let g = guard.clone();
    t.set(
        "rename",
        lua.create_function(move |_, (src, dst): (String, String)| {
            let e = g.at(&src, None).map_err(error)?;
            let m = e.dir.symlink_metadata(&e.name).map_err(error)?;
            let kind = if m.is_symlink() {
                ClaimKind::Link
            } else if m.is_dir() {
                ClaimKind::Tree
            } else if m.is_file() {
                ClaimKind::File
            } else {
                return Err(error("special file"));
            };
            g.at(&src, Some(kind)).map_err(error)?;
            let d = g.at(&dst, Some(kind)).map_err(error)?;
            #[cfg(unix)]
            {
                rustix::fs::renameat_with(
                    &e.dir,
                    &e.name,
                    &d.dir,
                    &d.name,
                    rustix::fs::RenameFlags::NOREPLACE,
                )
                .map_err(error)
            }
            #[cfg(windows)]
            {
                renamore::rename_exclusive(&e.path, &d.path).map_err(error)
            }
        })?,
    )?;
    t.set(
        "symlink",
        lua.create_function(move |_, (src, dst): (String, String)| {
            let d = guard.at(&dst, Some(ClaimKind::Link)).map_err(error)?;
            #[cfg(unix)]
            {
                d.dir.symlink_contents(src, d.name).map_err(error)
            }
            #[cfg(windows)]
            {
                situ_pal::publish_link(&plugin_path(&src), &d.path, false).map_err(error)
            }
        })?,
    )?;
    let g = Guard {
        claims: ctx.claims.clone(),
        roots: ctx.isolated_roots.clone(),
    };
    t.set(
        "with_lock",
        lua.create_function(
            move |_,
                  (p, second, third): (String, mlua::Value, Option<mlua::Function>)|
                  -> mlua::Result<mlua::MultiValue> {
                let (create, func) = match third {
                    Some(func) => {
                        let opts = second
                            .as_table()
                            .ok_or_else(|| error("with_lock options must be a table"))?;
                        let mut create = false;
                        for pair in opts.pairs::<String, mlua::Value>() {
                            let (k, v) = pair?;
                            match k.as_str() {
                                "create" => {
                                    create = v
                                        .as_boolean()
                                        .ok_or_else(|| error("with_lock.create must be boolean"))?;
                                }
                                _ => {
                                    return Err(error(format!("unknown with_lock option: {k}")));
                                }
                            }
                        }
                        (create, func)
                    }
                    None => {
                        let func = second
                            .as_function()
                            .cloned()
                            .ok_or_else(|| error("with_lock requires a callback function"))?;
                        (false, func)
                    }
                };
                let e = g.at(&p, Some(ClaimKind::File)).map_err(error)?;
                let _lock = situ_pal::acquire_lock(&e.path, create).map_err(error)?;
                func.call::<mlua::MultiValue>(())
            },
        )?,
    )?;
    Ok(())
}
