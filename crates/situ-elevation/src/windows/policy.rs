use super::*;

const BA: &str = "S-1-5-32-544";
const SY: &str = "S-1-5-18";
const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const PRIVATE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
#[derive(Clone, Copy)]
enum Policy {
    Volume,
    Install,
    Private,
}

fn open(
    path: &str,
    access: u32,
    share: u32,
    how: u32,
    security: Option<&Local>,
) -> io::Result<File> {
    let a = security.map(Local::attributes);
    owned(unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            access,
            share,
            a.as_ref().map_or(null(), |a| a),
            how,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    })
}
fn info(f: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    ok(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) })?;
    if i.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
        || unsafe { GetFileType(f.as_raw_handle()) } != FILE_TYPE_DISK
    {
        return Err(denied());
    }
    Ok(i)
}
fn path(f: &File) -> io::Result<String> {
    let mut buf = vec![0; 32768];
    let n = unsafe {
        GetFinalPathNameByHandleW(
            f.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_GUID,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err(denied());
    }
    String::from_utf16(&buf[..n]).map_err(|_| denied())
}
fn same_path(f: &File, want: &str) -> io::Result<()> {
    if path(f)?.eq_ignore_ascii_case(want) {
        Ok(())
    } else {
        Err(denied())
    }
}

// Check kernel-returned ACLs on pinned objects. Unknown ACE forms are not
// approximated. Private files have one exact owner and protected DACL, so a
// replacement never widens a preexisting object's grants.
fn permissions(f: &File, policy: Policy) -> io::Result<()> {
    object_permissions(f.as_raw_handle(), SE_FILE_OBJECT, policy)
}

pub(crate) fn registry_permissions(key: &winreg::RegKey, leaf: bool) -> io::Result<()> {
    use windows_sys::Win32::System::Registry::RegQueryValueExW;
    // The caller opens each component with REG_OPTION_OPEN_LINK. Reject even
    // ordinary keys with the reserved link value; do not read its contents.
    let rc = unsafe {
        RegQueryValueExW(
            key.raw_handle(),
            wide("SymbolicLinkValue").as_ptr(),
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    if rc != ERROR_FILE_NOT_FOUND {
        return Err(denied());
    }
    object_permissions(
        key.raw_handle(),
        SE_REGISTRY_KEY,
        if leaf {
            Policy::Private
        } else {
            Policy::Install
        },
    )
}

fn object_permissions(
    handle: HANDLE,
    object_type: SE_OBJECT_TYPE,
    policy: Policy,
) -> io::Result<()> {
    use windows_sys::Win32::System::Registry::{KEY_ALL_ACCESS, KEY_READ};
    let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let err = unsafe {
        GetSecurityInfo(
            handle,
            object_type,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    let _keep = Local(descriptor);
    if owner.is_null() || acl.is_null() || unsafe { IsValidAcl(acl) } == 0 {
        return Err(denied());
    }
    let owner = sid(owner)?;
    if !matches!(owner.as_str(), BA | SY | TI) {
        return Err(denied());
    }
    let private = matches!(policy, Policy::Private);
    let mut seen = 0;
    if private {
        let (mut flags, mut rev) = (0, 0);
        ok(unsafe { GetSecurityDescriptorControl(descriptor, &mut flags, &mut rev) })?;
        if flags & SE_DACL_PROTECTED == 0 || owner != BA || unsafe { (*acl).AceCount } != 2 {
            return Err(denied());
        }
    }
    for i in 0..unsafe { (*acl).AceCount } {
        let mut ace = null_mut();
        ok(unsafe { GetAce(acl, i.into(), &mut ace) })?;
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if !private && (header.AceFlags as u32 & INHERIT_ONLY_ACE != 0 || header.AceType == 1) {
            continue;
        }
        if header.AceType != 0 || (header.AceSize as usize) < size_of::<ACCESS_ALLOWED_ACE>() {
            return Err(denied());
        }
        let a = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let who = sid((&raw const a.SidStart).cast_mut().cast())?;
        if private {
            let full = if object_type == SE_REGISTRY_KEY {
                KEY_ALL_ACCESS
            } else {
                FILE_ALL_ACCESS
            };
            if a.Mask != full || header.AceFlags != 0 {
                return Err(denied());
            }
            seen |= match who.as_str() {
                BA => 1,
                SY => 2,
                _ => return Err(denied()),
            };
        } else if !matches!(who.as_str(), BA | SY | TI) {
            // The SOFTWARE key can contain this CREATOR OWNER inheritance template.
            // Its current owner was checked above; the leaf must separately have
            // a protected, non-inheriting DACL. This is not an ordinary user SID.
            if object_type == SE_REGISTRY_KEY
                && matches!(policy, Policy::Install)
                && who == "S-1-3-0"
                && u32::from(header.AceFlags) == CONTAINER_INHERIT_ACE
                && a.Mask == KEY_ALL_ACCESS
            {
                continue;
            }
            // Windows volume roots can allow users to create *other* top-level
            // directories. Our existing child is pinned and separately verified.
            let mut allowed = if object_type == SE_REGISTRY_KEY {
                KEY_READ
            } else {
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
            };
            if matches!(policy, Policy::Volume) {
                allowed |= FILE_ADD_SUBDIRECTORY | FILE_ADD_FILE;
            }
            if a.Mask & !allowed != 0 {
                return Err(denied());
            }
        }
    }
    if private && seen != 3 {
        return Err(denied());
    }
    Ok(())
}
fn pin(path: &str, dir: bool, policy: Policy) -> io::Result<File> {
    let f = open(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | if dir { FILE_SHARE_WRITE } else { 0 },
        OPEN_EXISTING,
        None,
    )?;
    let i = info(&f)?;
    if (i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != dir
        || (!dir && i.nNumberOfLinks != 1)
    {
        return Err(denied());
    }
    permissions(&f, policy)?;
    Ok(f)
}

pub(super) struct Installation {
    _pins: Vec<File>,
    root: String,
    pub(super) bin: String,
    pub(super) path: String,
}
impl Installation {
    pub(super) fn open() -> io::Result<Self> {
        let volume = pin(r"C:\", true, Policy::Volume)?;
        let guid = path(&volume)?;
        if !guid.starts_with(r"\\?\Volume{")
            || !guid.ends_with(r"}\")
            || guid.len() != 49
            || unsafe { GetDriveTypeW(wide(&guid).as_ptr()) } != 3
        {
            return Err(denied());
        }
        let mut fs = [0; 32];
        ok(unsafe {
            GetVolumeInformationByHandleW(
                volume.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            )
        })?;
        if !fs.starts_with(&wide("NTFS")) {
            return Err(denied());
        }
        // Use volume GUID paths from here on, never a mutable DOS drive alias.
        // A caller-local drive substitution must not choose the installation
        // volume. SystemRoot here is the kernel object-manager link, not an
        // environment variable or user's Known Folder.
        let system = open(
            r"\\?\GLOBALROOT\SystemRoot",
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            OPEN_EXISTING,
            None,
        )?;
        let boot = path(&system)?;
        if !boot
            .get(..guid.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&guid))
        {
            return Err(denied());
        }
        let root = format!(r"{guid}SituProtected");
        let bin = format!(r"{root}\bin");
        let exe = format!(r"{bin}\situ-elevation-worker.exe");
        let mut pins = vec![volume];
        for (p, d) in [(&root, true), (&bin, true), (&exe, false)] {
            let f = pin(p, d, Policy::Install)?;
            same_path(&f, p)?;
            pins.push(f)
        }
        for item in std::fs::read_dir(&bin)? {
            if !item?
                .file_name()
                .eq_ignore_ascii_case("situ-elevation-worker.exe")
            {
                return Err(denied());
            }
        }
        Ok(Self {
            _pins: pins,
            root,
            bin,
            path: exe,
        })
    }
    pub(super) fn verify_image(&self, h: HANDLE) -> io::Result<()> {
        let mut buf = vec![0; 32768];
        let mut n = buf.len() as u32;
        ok(unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) })?;
        let image = String::from_utf16(&buf[..n as usize]).map_err(|_| denied())?;
        let f = pin(&image, false, Policy::Install)?;
        same_path(&f, &self.path)
    }
}
pub(super) struct Managed {
    dir: String,
    _lock: File,
}
impl Managed {
    pub(super) fn open(inst: &Installation) -> io::Result<Self> {
        let dir = format!(r"{}\managed", inst.root);
        let lock = lock_directory(&dir)?;
        if info(&lock)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(denied());
        }
        same_path(&lock, &dir)?;
        permissions(&lock, Policy::Install)?;
        Ok(Self { dir, _lock: lock })
    }
    pub(super) fn inspect(&self, name: &str) -> io::Result<plan::Observation> {
        let p = format!(r"{}\{name}", self.dir);
        let mut f = match open(
            &p,
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ,
            OPEN_EXISTING,
            None,
        ) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                return Ok(plan::Observation::Absent);
            }
            Err(e) => return Err(e),
        };
        let i = regular(&f, &p)?;
        let size = ((i.nFileSizeHigh as u64) << 32) | i.nFileSizeLow as u64;
        if size > plan::MAX_FRAME as u64 {
            return Err(denied());
        }
        let mut hash = blake3::Hasher::new();
        let len = io::copy(&mut (&mut f).take(size + 1), &mut hash)?;
        if len != size {
            return Err(denied());
        }
        Ok(plan::Observation::File {
            pin: f,
            len,
            blake3: *hash.finalize().as_bytes(),
        })
    }
    pub(super) fn publish(
        &self,
        e: &plan::Entry<'_>,
        bytes: &[u8],
        mut pin: Option<File>,
    ) -> io::Result<FileState> {
        let expected = pin.as_ref().map(file_id).transpose()?;
        if e.replaces() != expected.is_some() {
            return Err(denied());
        }
        let mut random = [0; 32];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let tmp = format!(r"{}\.situ-{}", self.dir, blake3::hash(&random).to_hex());
        let p = format!(r"{}\{}", self.dir, e.name);
        let mut f = open(
            &tmp,
            GENERIC_WRITE | READ_CONTROL,
            0,
            CREATE_NEW,
            Some(&sd(PRIVATE)?),
        )?;
        let result = (|| -> io::Result<()> {
            regular(&f, &tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            for delay in [0, 5, 15, 40] {
                if delay != 0 {
                    thread::sleep(Duration::from_millis(delay))
                }
                let observed = self.inspect(e.name)?;
                e.check(observed.state())?;
                if let Some(id) = expected
                    && file_id(observed.handle()?)? != id
                {
                    return Err(denied());
                }
                // Both read handles deny delete sharing until this final check.
                // Keep the directory's worker lock across the rename and retries.
                drop(observed);
                drop(pin.take());
                let flags = MOVEFILE_WRITE_THROUGH
                    | if e.replaces() {
                        MOVEFILE_REPLACE_EXISTING
                    } else {
                        0
                    };
                match ok(unsafe { MoveFileExW(wide(&tmp).as_ptr(), wide(&p).as_ptr(), flags) }) {
                    Ok(()) => return Ok(()),
                    Err(err)
                        if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                            && delay < 40 => {}
                    Err(err) => return Err(err),
                }
            }
            Err(denied())
        })();
        if let Err(err) = result {
            std::fs::remove_file(&tmp)?;
            return Err(err);
        }
        let state = self.inspect(e.name)?.state();
        if state
            != (FileState::PrivateFile {
                len: bytes.len() as u64,
                blake3: *blake3::hash(bytes).as_bytes(),
            })
        {
            return Err(denied());
        }
        Ok(state)
    }
}
// Renaming a staged child requires write sharing on its parent. Workers all
// request FILE_LIST_DIRECTORY (read access), which this share mode excludes.
// Delete sharing stays disabled so the directory itself remains pinned.
fn lock_directory(dir: &str) -> io::Result<File> {
    open(
        dir,
        READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
        FILE_SHARE_WRITE,
        OPEN_EXISTING,
        None,
    )
}

#[cfg(test)]
#[test]
fn locked_directory_allows_child_rename_but_not_a_second_worker() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("situ-lock-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let result = (|| {
        let lock = lock_directory(dir.to_str().ok_or_else(denied)?)?;
        let name = path(&lock)?;
        assert_eq!(
            lock_directory(&name).unwrap_err().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        let temp = format!(r"{name}\staged");
        let target = format!(r"{name}\published");
        std::fs::write(&temp, b"test")?;
        ok(unsafe {
            MoveFileExW(
                wide(&temp).as_ptr(),
                wide(&target).as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        })?;
        assert_eq!(std::fs::read(&target)?, b"test");
        Ok(())
    })();
    std::fs::remove_dir_all(dir)?;
    result
}

pub(super) fn file_id(f: &File) -> io::Result<(u64, [u8; 16])> {
    let mut id = FILE_ID_INFO::default();
    ok(unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    })?;
    Ok((id.VolumeSerialNumber, id.FileId.Identifier))
}
fn regular(f: &File, p: &str) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let i = info(f)?;
    if i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 || i.nNumberOfLinks != 1 {
        return Err(denied());
    }
    same_path(f, p)?;
    permissions(f, Policy::Private)?;
    Ok(i)
}
