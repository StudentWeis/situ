use super::PublishMode;
use std::{
    fs::{self, File},
    io::{self, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::FromRawHandle},
    path::Path,
    process::Command,
    thread,
    time::Duration,
};
use windows_permissions::{
    LocalBox, SecurityDescriptor,
    constants::{SeObjectType::SE_FILE_OBJECT, SecurityInformation},
    utilities::current_process_sid,
    wrappers,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
};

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

fn private_descriptor() -> io::Result<LocalBox<SecurityDescriptor>> {
    let user = current_process_sid()?;
    format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)")
        .parse()
        .map_err(|_| io::Error::other("E_TARGET_ACL"))
}

fn existing_dacl_descriptor(path: &Path) -> io::Result<LocalBox<SecurityDescriptor>> {
    let file = File::options()
        .access_mode(winapi::um::winnt::READ_CONTROL)
        .custom_flags(winapi::um::winbase::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let sd = wrappers::GetSecurityInfo(&file, SE_FILE_OBJECT, SecurityInformation::Dacl)?;
    let sddl = wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(
        &sd,
        SecurityInformation::Dacl,
    )?
    .into_string()
    .map_err(|_| io::Error::other("E_TARGET_ACL"))?;
    let protected = if sddl.starts_with("D:P") {
        sddl
    } else if let Some(rest) = sddl.strip_prefix("D:") {
        let (flags, aces) = rest
            .split_once('(')
            .ok_or_else(|| io::Error::other("E_TARGET_ACL"))?;
        let flags = flags.replace("AI", "").replace("AR", "");
        format!("D:P{flags}({aces}")
    } else {
        return Err(io::Error::other("E_TARGET_ACL"));
    };
    protected
        .parse()
        .map_err(|_| io::Error::other("E_TARGET_ACL"))
}

#[allow(unsafe_code)]
fn create_new_with_sd(path: &Path, sd: Option<&SecurityDescriptor>) -> io::Result<File> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let sa = sd.map(|desc| SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (desc as *const SecurityDescriptor).cast_mut().cast(),
        bInheritHandle: 0,
    });
    let sa_ptr = sa
        .as_ref()
        .map_or(std::ptr::null(), |s| s as *const SECURITY_ATTRIBUTES);
    // SAFETY: `wide` is NUL-terminated for the call duration, and `sa_ptr` is either null
    // or points to a live `SECURITY_ATTRIBUTES` backed by a live `SecurityDescriptor`.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            sa_ptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` returned a newly owned valid file handle.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

pub(super) fn publish_inner(
    path: &Path,
    bytes: &[u8],
    mode: PublishMode,
    intent: super::Intent,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    let original = retry(|| intent.identity(path))?;
    let sd = match &mode {
        PublishMode::Private => Some(private_descriptor()?),
        PublishMode::Exact(_) if matches!(intent, super::Intent::Replace(_)) => {
            Some(existing_dacl_descriptor(path)?)
        }
        PublishMode::Default | PublishMode::Exact(_) => None,
    };
    let readonly = match &mode {
        PublishMode::Exact(p) => p.readonly(),
        PublishMode::Default | PublishMode::Private => false,
    };
    let temp = tempfile::Builder::new().make_in(parent, |new| {
        let mut file = create_new_with_sd(new, sd.as_deref())?;
        let write_result = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(new);
            return Err(err);
        }
        if readonly {
            let mut perms = fs::metadata(new)?.permissions();
            perms.set_readonly(true);
            fs::set_permissions(new, perms)?;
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
        r.map_err(|e| {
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
