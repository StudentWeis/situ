//! Path-entry resolution and same-directory publication. Never follow a target's final link.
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

pub fn publish(
    path: &Path,
    bytes: &[u8],
    replace: bool,
    permissions: Option<fs::Permissions>,
) -> io::Result<()> {
    publish_inner(
        path,
        bytes,
        permissions,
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
    permissions: Option<fs::Permissions>,
    expected: &[u8],
) -> io::Result<()> {
    publish_inner(path, bytes, permissions, Intent::Replace(Some(expected)))
}
/// Replace an owned final link entry with bytes. Compare the raw link payload,
/// not its resolved destination. Neither target metadata nor ACL is inherited.
pub fn publish_materialized(
    path: &Path,
    expected_link: &Path,
    bytes: &[u8],
    permissions: Option<fs::Permissions>,
) -> io::Result<()> {
    publish_inner(path, bytes, permissions, Intent::Materialize(expected_link))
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
            || matches!(self,Self::Replace(Some(bytes)) if fs::read(path)?!=bytes)
        {
            return Err(io::Error::other("E_TARGET_CHANGED"));
        }
        Ok(())
    }
}
#[cfg(unix)]
fn publish_inner(
    path: &Path,
    bytes: &[u8],
    permissions: Option<Permissions>,
    intent: Intent,
) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| io::Error::other("no parent"))?;
    let original = intent.identity(path)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    use std::os::unix::fs::PermissionsExt;
    temp.as_file()
        .set_permissions(permissions.unwrap_or_else(|| Permissions::from_mode(0o600)))?;
    temp.as_file().sync_all()?;
    if !matches!(intent, Intent::Create) {
        intent.recheck(path, original)?;
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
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
    publish(path, bytes, replace, None)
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
