use std::{
    fs::{self, Permissions},
    io,
    path::Path,
    process::Command,
    thread,
    time::Duration,
};

// CreateNew with a creation-time DACL: a post-create Set-Acl on a populated file would
// disclose sensitive bytes through handles opened before the DACL was installed.
const CREATE: &str = r#"$ErrorActionPreference='Stop'
if ($env:SITU_INHERIT -eq '1') {
  $acl=[IO.File]::GetAccessControl($env:SITU_DEST)
  $acl.SetAccessRuleProtection($true,$true)
} else {
  $acl=[Security.AccessControl.FileSecurity]::new()
  $acl.SetAccessRuleProtection($true,$false)
  $ids=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')
  foreach ($id in $ids) {
    $sid=[Security.Principal.SecurityIdentifier]::new($id)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
  }
}
$f=[IO.FileStream]::new($env:SITU_NEW,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::FullControl,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
try{
  try{
    [Console]::OpenStandardInput().CopyTo($f)
    $f.Flush($true)
  }finally{$f.Dispose()}
  if ($env:SITU_READONLY -eq '1'){[IO.File]::SetAttributes($env:SITU_NEW,[IO.FileAttributes]::ReadOnly)}
}catch{[IO.File]::Delete($env:SITU_NEW);throw}
"#;
mod private;
pub use private::is_private;

fn retry<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for ms in [5, 15, 40] {
        match f() {
            Err(e) if e.raw_os_error() == Some(32) => thread::sleep(Duration::from_millis(ms)),
            other => return other,
        }
    }
    f().map_err(|e| {
        if e.raw_os_error() == Some(32) {
            io::Error::other("E_TARGET_LOCKED")
        } else {
            e
        }
    })
}
pub fn system_powershell() -> io::Result<Command> {
    Ok(Command::new(
        known_folders::get_known_folder_path(known_folders::KnownFolder::System)
            .ok_or_else(|| io::Error::other("E_WINDOWS_SYSTEM_DIR"))?
            .join(r"WindowsPowerShell\v1.0\powershell.exe"),
    ))
}
pub(super) fn publish_inner(
    path: &Path,
    bytes: &[u8],
    permissions: Option<Permissions>,
    intent: super::Intent,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    let original = retry(|| intent.identity(path))?;
    let temp = tempfile::Builder::new().make_in(parent, |new| {
        let mut cmd = system_powershell()?;
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", CREATE])
            .env("SITU_NEW", dunce::simplified(new))
            .env("SITU_DEST", dunce::simplified(path))
            .env(
                "SITU_INHERIT",
                if matches!(intent, super::Intent::Replace(_)) && permissions.is_some() {
                    "1"
                } else {
                    "0"
                },
            );
        cmd.env(
            "SITU_READONLY",
            if permissions.as_ref().is_some_and(|p| p.readonly()) {
                "1"
            } else {
                "0"
            },
        );
        if !super::process::run_input(cmd, Duration::from_secs(60), bytes)?
            .status
            .success()
        {
            return Err(io::Error::other("E_TARGET_ACL"));
        }
        Ok(())
    })?;
    let mut pending = Some(temp);
    retry(|| {
        intent.recheck(path, original)?;
        let file = pending.take().unwrap();
        let r = if !matches!(intent, super::Intent::Create) {
            file.persist(path)
        } else {
            file.persist_noclobber(path)
        };
        r.map(|_| ()).map_err(|e| {
            pending = Some(e.file);
            e.error
        })
    })
}

/// Create a directory junction only when the declaration explicitly selected it.
pub fn publish_junction(source: &Path, target: &Path, replace: bool) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("E_TARGET_TYPE"))?;
    let src = parent.join(source).canonicalize()?;
    if !src.is_dir() {
        return Err(io::Error::other("E_TARGET_TYPE"));
    }
    let make = |p: &Path| -> io::Result<()> {
        // New-Item has no LiteralPath mode. Reject wildcard characters rather than address
        // a different directory. Never use -Force: an occupied entry is a conflict.
        let paths = [src.as_path(), p];
        if paths.iter().any(|s| {
            s.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .contains(['*', '?', '[', ']'])
        }) {
            return Err(io::Error::other("E_TARGET_PATH"));
        }
        let mut c = system_powershell()?;
        c.args(["-NoProfile","-NonInteractive","-Command",r#"$ErrorActionPreference='Stop'; $null=Microsoft.PowerShell.Management\New-Item -ItemType Junction -Path $env:SITU_LINK -Target $env:SITU_SRC"#]).env("SITU_LINK",dunce::simplified(p)).env("SITU_SRC",dunce::simplified(&src));
        if !super::process::run(c, Duration::from_secs(20))?
            .status
            .success()
        {
            return Err(io::Error::other("E_WIN_JUNCTION"));
        }
        Ok(())
    };
    if !replace {
        return make(target);
    }
    // A junction is not an ordinary directory. Do not remove or move a directory to
    // emulate replacement on a Windows filesystem that refuses atomic rename.
    if fs::read_link(target).is_err() {
        return Err(io::Error::other("E_OWNER_CONFLICT"));
    }
    let dir = tempfile::tempdir_in(parent)?;
    let link = dir.path().join("entry");
    make(&link)?;
    retry(|| fs::rename(&link, target))
}
/// Explicit Windows batch contract. Reject expansion/redirection characters in the
/// wrapper path as well as arguments. No shell fallback in native program dispatch.
pub fn cmd_shim(program: &Path, args: &[&str]) -> io::Result<Command> {
    use std::os::windows::process::CommandExt;
    if !program.is_absolute()
        || !program
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    {
        return Err(io::Error::other("E_EXEC_BATCH_REQUIRED"));
    }
    let p = dunce::simplified(program)
        .to_str()
        .ok_or_else(|| io::Error::other("E_EXEC_ARGV"))?;
    let tokens = std::iter::once(p)
        .chain(args.iter().copied())
        .collect::<Vec<_>>();
    if tokens.iter().any(|s| {
        !s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " -_.:/\\=@,+".contains(c))
    }) {
        return Err(io::Error::other("E_EXEC_BATCH_ARG"));
    }
    let line = tokens
        .into_iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let mut c = Command::new(
        known_folders::get_known_folder_path(known_folders::KnownFolder::System)
            .ok_or_else(|| io::Error::other("E_WINDOWS_SYSTEM_DIR"))?
            .join("cmd.exe"),
    );
    c.raw_arg(format!("/d /v:off /s /c \"{line}\""));
    Ok(c)
}

pub fn publish_link(source: &Path, target: &Path, replace: bool) -> io::Result<()> {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    let is_dir = fs::metadata(parent.join(source))?.is_dir();
    let make = |p: &Path| {
        (if is_dir {
            symlink_dir(source, p)
        } else {
            symlink_file(source, p)
        })
        .map_err(|e| {
            if e.raw_os_error() == Some(1314) {
                io::Error::other("E_WIN_SYMLINK_PRIVILEGE: ms-settings:developers")
            } else {
                e
            }
        })
    };
    if !replace {
        return make(target);
    }
    if !fs::symlink_metadata(target)?.is_symlink() {
        return Err(io::Error::other("E_OWNER_CONFLICT"));
    }
    let stage = tempfile::tempdir_in(parent)?;
    let link = stage.path().join("entry");
    make(&link)?;
    retry(|| fs::rename(&link, target))
}
