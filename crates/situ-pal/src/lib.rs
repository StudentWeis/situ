//! Path-entry resolution, process queries, and same-directory publication.
//! Never follow a target's final link.
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};
#[cfg(unix)]
use std::{fs::Permissions, io::Write};
#[cfg(unix)]
use tempfile::NamedTempFile;
#[cfg(windows)]
mod claim_identity;
pub mod process;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::publish_inner;
#[cfg(windows)]
pub use windows::{cmd_shim, publish_junction, publish_link, system_powershell};

/// Permission policy for atomic file publication.
#[derive(Clone, Debug)]
pub enum PublishMode {
    /// Standard user-created file permissions (respecting process umask on Unix
    /// and parent directory ACL inheritance on Windows).
    Default,
    /// Owner-private permissions (`0o600` on Unix; protected current-user,
    /// SYSTEM, and Administrators DACL on Windows) applied at creation time.
    Private,
    /// Explicit permissions (Unix mode bits; Windows readonly flag and preserved
    /// target ACL when replacing an existing file).
    Exact(fs::Permissions),
}

/// Returns true if `meta` describes a symbolic link or Windows reparse point.
pub fn is_link_metadata(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.is_symlink() || meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

/// Remove a file, symlink, or Windows directory junction without descending into it.
pub fn remove_entry(path: &Path, is_link: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attr = fs::symlink_metadata(path)?.file_attributes();
        if is_link && attr & 0x410 == 0x410 {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = is_link;
        fs::remove_file(path)
    }
}

/// Locate an executable by searching `PATH`, then checking fallback absolute locations.
pub fn find_program(name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths).filter(|p| p.is_absolute()) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for path in fallbacks {
        let candidate = Path::new(path);
        if candidate.is_file() {
            return Some(candidate.to_owned());
        }
    }
    None
}

/// List process executable paths and names belonging to the current user.
pub fn running_user_processes() -> io::Result<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = rustix::process::getuid().as_raw();
        let mut names = Vec::new();
        for entry in fs::read_dir("/proc")? {
            let Ok(entry) = entry else { continue };
            let file_name = entry.file_name();
            if !file_name
                .to_str()
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
                continue;
            }
            let pid_dir = entry.path();
            let Ok(meta) = fs::metadata(&pid_dir) else {
                continue;
            };
            if meta.uid() != uid {
                continue;
            }
            if let Ok(comm) = fs::read_to_string(pid_dir.join("comm")) {
                let comm = comm.trim();
                if !comm.is_empty() {
                    names.push(comm.to_owned());
                }
            }
            if let Ok(exe) = fs::read_link(pid_dir.join("exe")) {
                if let Some(s) = exe.to_str() {
                    names.push(s.to_owned());
                }
                if let Some(base) = exe.file_name().and_then(|s| s.to_str()) {
                    names.push(base.to_owned());
                }
            }
            if let Ok(cmdline) = fs::read(pid_dir.join("cmdline"))
                && let Some(argv0) = cmdline.split(|b| *b == 0).next()
                && let Ok(s) = std::str::from_utf8(argv0)
                && !s.is_empty()
            {
                names.push(s.to_owned());
                if let Some(base) = Path::new(s).file_name().and_then(|n| n.to_str()) {
                    names.push(base.to_owned());
                }
            }
        }
        Ok(names)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let ps = find_program("ps", &["/bin/ps", "/usr/bin/ps"])
            .ok_or_else(|| io::Error::other("E_PROCESS_PROBE"))?;
        let uid = rustix::process::getuid().as_raw().to_string();
        let output = std::process::Command::new(ps)
            .args(["-u", &uid, "-o", "comm="])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other("E_PROCESS_PROBE"));
        }
        let text =
            String::from_utf8(output.stdout).map_err(|_| io::Error::other("E_PROCESS_PROBE"))?;
        let mut names = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            names.push(trimmed.to_owned());
            if let Some(base) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) {
                names.push(base.to_owned());
            }
        }
        Ok(names)
    }
    #[cfg(windows)]
    {
        let exe = PathBuf::from(
            std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("E_PROCESS_PROBE"))?,
        )
        .join("System32/tasklist.exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args(["/NH", "/FO", "CSV"]);
        if let Ok(user) = std::env::var("USERNAME")
            && !user.is_empty()
            && !user.contains(['"', '\r', '\n'])
        {
            cmd.args(["/FI", &format!("USERNAME eq {user}")]);
        }
        let out = cmd.output()?;
        if !out.status.success() {
            return Err(io::Error::other("E_PROCESS_PROBE"));
        }
        let mut names = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix('"')
                && let Some(name) = rest.split('"').next()
                && !name.is_empty()
            {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }
}

/// Resolve existing ancestors physically. Never interpret `..` lexically across a symlink.
pub fn entry(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(io::Error::other("non-absolute or ambiguous path"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("root is not a target"))?;
    let mut ancestor = parent;
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or(e)?
            }
            Err(e) => return Err(e),
        }
    }
    #[cfg(target_os = "macos")]
    let resolved = {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let real = rustix::fs::getpath(fs::File::open(ancestor)?)?;
        PathBuf::from(OsStr::from_bytes(real.as_bytes()))
    };
    #[cfg(not(target_os = "macos"))]
    let resolved = ancestor.canonicalize()?;
    if !resolved.is_dir() {
        return Err(io::Error::other("ancestor not a directory"));
    }
    let entry = resolved.join(path.strip_prefix(ancestor).map_err(io::Error::other)?);
    #[cfg(target_os = "macos")]
    {
        use rustix::fs::{Mode, OFlags, open};
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        use unicode_normalization::UnicodeNormalization;
        // Open a final symlink *as the link*, including dangling links. F_GETPATH
        // recovers existing component spelling on case-insensitive volumes.
        let existing = match fs::symlink_metadata(&entry) {
            Ok(m) if m.is_symlink() || m.is_file() || m.is_dir() => {
                match open(
                    &entry,
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::SYMLINK,
                    Mode::empty(),
                ) {
                    Ok(fd) => {
                        let name = rustix::fs::getpath(fd)?;
                        PathBuf::from(OsStr::from_bytes(name.as_bytes()))
                    }
                    Err(rustix::io::Errno::ACCESS) if m.is_file() => {
                        private_entry_spelling(&entry, &m)?
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(_) => entry,
            Err(e) if e.kind() == io::ErrorKind::NotFound => entry,
            Err(e) => return Err(e),
        };
        Ok(match existing.to_str() {
            Some(s) => PathBuf::from(s.nfd().collect::<String>()),
            None => existing,
        })
    }
    #[cfg(not(target_os = "macos"))]
    Ok(entry)
}

// Recover the kernel's entry spelling from its readable parent, without granting
// content access. For a multiply linked inode only an exact name is conclusive.
#[cfg(target_os = "macos")]
fn private_entry_spelling(path: &Path, metadata: &fs::Metadata) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirEntryExt, MetadataExt};
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    for item in fs::read_dir(parent)? {
        let item = item?;
        if item.ino() == metadata.ino()
            && (metadata.nlink() == 1 || Some(item.file_name().as_os_str()) == path.file_name())
        {
            let candidate = item.path();
            let current = fs::symlink_metadata(&candidate)?;
            if current.is_file()
                && (current.dev(), current.ino(), current.nlink())
                    == (metadata.dev(), metadata.ino(), metadata.nlink())
            {
                return Ok(candidate);
            }
        }
    }
    Err(io::Error::other("cannot establish private entry spelling"))
}

pub fn publish(path: &Path, bytes: &[u8], replace: bool, mode: PublishMode) -> io::Result<()> {
    publish_inner(
        path,
        bytes,
        mode,
        if replace {
            Intent::Replace(None)
        } else {
            Intent::Create
        },
    )
}

/// Compare the exact preimage after staging and immediately before replacement.
/// This detects drift; it does not replace a lock shared with an external writer.
pub fn publish_checked(
    path: &Path,
    bytes: &[u8],
    mode: PublishMode,
    expected: &[u8],
) -> io::Result<()> {
    publish_inner(path, bytes, mode, Intent::Replace(Some(expected)))
}

/// Replace an owned final link entry with bytes. Compare the raw link payload,
/// not its resolved destination. Neither target metadata nor ACL is inherited.
pub fn publish_materialized(
    path: &Path,
    expected_link: &Path,
    bytes: &[u8],
    mode: PublishMode,
) -> io::Result<()> {
    publish_inner(path, bytes, mode, Intent::Materialize(expected_link))
}

#[derive(Copy, Clone)]
enum Intent<'a> {
    Create,
    Replace(Option<&'a [u8]>),
    Materialize(&'a Path),
}
impl Intent<'_> {
    fn identity(self, path: &Path) -> io::Result<Option<(u64, u128)>> {
        match self {
            Self::Create => Ok(None),
            Self::Replace(_) => replaceable(path).map(Some),
            Self::Materialize(raw) => {
                if !fs::symlink_metadata(path)?.is_symlink()
                    || fs::read_link(path)?.as_os_str() != raw.as_os_str()
                {
                    return Err(io::Error::other("E_TARGET_CHANGED"));
                }
                Ok(None)
            }
        }
    }
    fn recheck(self, path: &Path, original: Option<(u64, u128)>) -> io::Result<()> {
        if self.identity(path)? != original
            || matches!(self, Self::Replace(Some(bytes)) if fs::read(path)? != bytes)
        {
            return Err(io::Error::other("E_TARGET_CHANGED"));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn publish_inner(path: &Path, bytes: &[u8], mode: PublishMode, intent: Intent) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let parent = path.parent().ok_or_else(|| io::Error::other("no parent"))?;
    let original = intent.identity(path)?;
    match mode {
        PublishMode::Default => {
            // Create with O_CREAT|O_EXCL and default mode 0o666 so the kernel applies the
            // process umask without mutating umask globally or exposing private files.
            let mut temp = tempfile::Builder::new().make_in(parent, |new| {
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(new)?;
                f.write_all(bytes)?;
                f.sync_all()?;
                Ok(f)
            })?;
            let _ = temp.as_file_mut();
            if !matches!(intent, Intent::Create) {
                intent.recheck(path, original)?;
                temp.persist(path).map_err(|e| e.error)?;
            } else {
                temp.persist_noclobber(path).map_err(|e| e.error)?;
            }
        }
        PublishMode::Private | PublishMode::Exact(_) => {
            let mut temp = NamedTempFile::new_in(parent)?;
            temp.write_all(bytes)?;
            let perms = match mode {
                PublishMode::Private => Permissions::from_mode(0o600),
                PublishMode::Exact(p) => p,
                PublishMode::Default => unreachable!(),
            };
            temp.as_file().set_permissions(perms)?;
            temp.as_file().sync_all()?;
            if !matches!(intent, Intent::Create) {
                intent.recheck(path, original)?;
                temp.persist(path).map_err(|e| e.error)?;
            } else {
                temp.persist_noclobber(path).map_err(|e| e.error)?;
            }
        }
    }
    sync_parent(parent)
}

fn replaceable(path: &Path) -> io::Result<(u64, u128)> {
    let (id, links) = file_identity(path)?;
    if links != 1 {
        return Err(io::Error::other("E_TARGET_HARDLINK"));
    }
    Ok(id)
}

pub fn publish_private(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    publish(path, bytes, replace, PublishMode::Private)
}

/// Physical identity for read-only alias comparison. Does not authorize publication.
pub fn claim_identity(path: &Path) -> io::Result<(u64, u128)> {
    match file_identity(path) {
        Ok((id, _)) => Ok(id),
        #[cfg(windows)]
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => claim_identity::from_parent(path),
        Err(e) => Err(e),
    }
}

/// Identity and link count of a regular file. Fail closed on reparse points and
/// non-files; callers that manage a link must compare the link entry instead.
pub fn file_identity(path: &Path) -> io::Result<((u64, u128), u64)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::other("E_TARGET_TYPE"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(((meta.dev() as u64, meta.ino() as u128), meta.nlink() as u64))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(io::Error::other("E_TARGET_TYPE"));
        }
        let a = file_id::get_high_res_file_id(path)?;
        // Link counts are metadata. Do not request read access to private file contents.
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(winapi::um::winbase::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let links = winapi_util::file::information(&file)?.number_of_links();
        if a != file_id::get_high_res_file_id(path)? {
            return Err(io::Error::other("E_TARGET_CHANGED"));
        }
        match a {
            file_id::FileId::HighRes {
                volume_serial_number,
                file_id,
            } => Ok(((volume_serial_number, file_id), links)),
            _ => Err(io::Error::other("E_TARGET_IDENTITY")),
        }
    }
}

#[cfg(unix)]
pub fn is_private(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path)?;
    Ok(m.is_file() && m.uid() == rustix::process::getuid().as_raw() && m.mode() & 0o7777 == 0o600)
}
#[cfg(windows)]
pub use windows::is_private;

/// Returns true if `path` exists as a regular, non-linked file owned by the current user.
pub fn is_owned_lock_file(path: &Path) -> io::Result<bool> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || is_link_metadata(&m) {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != rustix::process::geteuid().as_raw() {
            return Ok(false);
        }
    }
    Ok(file_identity(path)?.1 == 1)
}

/// Open and acquire an exclusive non-blocking cooperative lock on `path`.
/// Never follows a final symlink; verifies regular single-link identity and ownership.
pub fn acquire_lock(path: &Path, create: bool) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        use std::os::unix::fs::MetadataExt;
        let mut flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        if create {
            flags |= OFlags::CREATE;
        }
        let fd = open(path, flags, Mode::RUSR | Mode::WUSR).map_err(|e| {
            let io_err: io::Error = e.into();
            if io_err.kind() == io::ErrorKind::NotFound {
                io::Error::other("E_SHARED_LOCK_REQUIRED")
            } else if io_err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                io::Error::other("E_TARGET_TYPE")
            } else {
                io_err
            }
        })?;
        let file = fs::File::from(fd);
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("E_TARGET_TYPE"));
        }
        if meta.nlink() != 1 {
            return Err(io::Error::other("E_TARGET_HARDLINK"));
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(io::Error::other("E_TARGET_ACL"));
        }
        file.try_lock()
            .map_err(|_| io::Error::other("E_SHARED_LOCK_BUSY"))?;
        let expected = ((meta.dev() as u64, meta.ino() as u128), 1);
        if entry(path)? != path || file_identity(path)? != expected {
            return Err(io::Error::other("E_SHARED_LOCK_CHANGED"));
        }
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match fs::symlink_metadata(path) {
            Ok(m) => {
                if !m.is_file() || is_link_metadata(&m) {
                    return Err(io::Error::other("E_TARGET_TYPE"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !create => {
                return Err(io::Error::other("E_SHARED_LOCK_REQUIRED"));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .custom_flags(winapi::um::winbase::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let identity = file_identity(path)?;
        if identity.1 != 1 {
            return Err(io::Error::other("E_TARGET_HARDLINK"));
        }
        file.try_lock()
            .map_err(|_| io::Error::other("E_SHARED_LOCK_BUSY"))?;
        if entry(path)? != path || file_identity(path)? != identity {
            return Err(io::Error::other("E_SHARED_LOCK_CHANGED"));
        }
        Ok(file)
    }
}

pub fn sync_parent(parent: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

#[cfg(unix)]
pub fn publish_link(source: &Path, target: &Path, replace: bool) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("no parent"))?;
    if replace {
        if !fs::symlink_metadata(target)?.is_symlink() {
            return Err(io::Error::other("E_OWNER_CONFLICT"));
        }
        let staging = tempfile::tempdir_in(parent)?;
        let link = staging.path().join("entry");
        std::os::unix::fs::symlink(source, &link)?;
        fs::rename(link, target)?;
    } else {
        std::os::unix::fs::symlink(source, target)?;
    }
    sync_parent(parent)
}
