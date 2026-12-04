use crate::{backend::directory, denied};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use std::{
    ffi::{CStr, c_void},
    fs::{DirBuilder, File},
    io::{self, Read, Write},
    mem::{MaybeUninit, size_of},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{
            fs::DirBuilderExt,
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    path::PathBuf,
};

pub(super) const WORKER: &str = "/private/etc/situ/bin/situ-elevation-worker";
unsafe extern "C" {
    fn acl_get_fd_np(fd: i32, ty: i32) -> *mut c_void;
    fn acl_get_link_np(path: *const libc::c_char, ty: i32) -> *mut c_void;
    fn acl_free(p: *mut c_void) -> i32;
}
// acl_get_fd_np returns ENOENT for an existing fd without an extended ACL.
// An allow ACL can grant more than the POSIX mode; reject *all* extended ACLs.
fn no_acl(acl: *mut c_void) -> io::Result<()> {
    if acl.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(err)
        }
    } else {
        unsafe { acl_free(acl) };
        Err(denied())
    }
}
pub(super) fn local(fd: &impl AsFd) -> io::Result<()> {
    let fd = fd.as_fd().as_raw_fd();
    let mut s = MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(fd, s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let s = unsafe { s.assume_init() };
    if s.f_flags & libc::MNT_LOCAL as u32 == 0
        || unsafe { CStr::from_ptr(s.f_fstypename.as_ptr()) }.to_bytes() != b"apfs"
    {
        return Err(denied());
    }
    no_acl(unsafe { acl_get_fd_np(fd, 0x100) })
}
pub(super) fn installation() -> io::Result<()> {
    let sys = directory(&["usr", "bin"])?;
    let sudo = fs::statat(&sys, "sudo", AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(sudo.st_mode) != FileType::RegularFile
        || sudo.st_uid != 0
        || sudo.st_mode & 0o6022 != 0o4000
        || sudo.st_mode & 0o111 == 0
    {
        return Err(denied());
    }
    // System sudo is execute-only on macOS. Its checked parent cannot be renamed by the caller.
    no_acl(unsafe { acl_get_link_np(c"/usr/bin/sudo".as_ptr(), 0x100) })?;
    let bin = directory(&["private", "etc", "situ", "bin"])?;
    let f = fs::openat(
        &bin,
        "situ-elevation-worker",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    local(&f)?;
    let s = fs::fstat(f)?;
    if FileType::from_raw_mode(s.st_mode) != FileType::RegularFile
        || s.st_uid != 0
        || s.st_nlink != 1
        || s.st_mode & 0o6022 != 0
        || s.st_mode & 0o111 == 0
    {
        return Err(denied());
    }
    Ok(())
}
fn folder(name: &str) -> io::Result<PathBuf> {
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(denied());
    }
    Ok(PathBuf::from(format!("/private/tmp/situ-{name}")))
}
pub(super) fn addr(name: &str) -> io::Result<SocketAddr> {
    SocketAddr::from_pathname(folder(name)?.join("s"))
}
pub(super) struct Endpoint(PathBuf);
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("s"));
        let _ = std::fs::remove_dir(&self.0);
    }
}
pub(super) fn bind(name: &str) -> io::Result<(UnixListener, Endpoint)> {
    let private = directory(&["private"])?;
    let tmp = fs::openat(
        &private,
        "tmp",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    local(&tmp)?;
    let s = fs::fstat(tmp)?;
    if s.st_uid != 0 || s.st_mode & 0o1000 == 0 {
        return Err(denied());
    }
    let path = folder(name)?;
    DirBuilder::new().mode(0o700).create(&path)?;
    let endpoint = Endpoint(path);
    let f = File::open(&endpoint.0)?;
    local(&f)?;
    let st = fs::fstat(f)?;
    if st.st_uid != rustix::process::getuid().as_raw() || st.st_mode & 0o7777 != 0o700 {
        return Err(denied());
    }
    Ok((UnixListener::bind_addr(&addr(name)?)?, endpoint))
}
fn peer(s: &UnixStream) -> io::Result<(u32, i32)> {
    let fd = s.as_raw_fd();
    let (mut uid, mut gid, mut pid) = (0, 0, 0i32);
    let mut n = size_of::<i32>() as libc::socklen_t;
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0
        || unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut i32).cast(),
                &mut n,
            )
        } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if n as usize != size_of::<i32>() || pid <= 0 {
        return Err(denied());
    }
    Ok((uid, pid))
}
pub(super) fn verify_app(s: &mut UnixStream, uid: u32, pid: i32) -> io::Result<()> {
    if peer(s).map_err(crate::at("caller_socket_credentials"))? != (uid, pid) {
        return Err(crate::at("caller_identity")(denied()));
    }
    if std::env::current_exe().map_err(crate::at("worker_image"))? != std::path::Path::new(WORKER) {
        return Err(crate::at("worker_image")(denied()));
    }
    installation().map_err(crate::at("worker_installation"))?;
    // sudo may insert a monitor. The ancestry check needs only PID and PPID;
    // full BSD process information is not always available for system processes.
    let mut child = std::process::id();
    for _ in 0..8 {
        let mut info = MaybeUninit::<libc::proc_bsdshortinfo>::uninit();
        let n = size_of::<libc::proc_bsdshortinfo>() as i32;
        let count = unsafe {
            libc::proc_pidinfo(
                child as i32,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                n,
            )
        };
        if count <= 0 {
            return Err(crate::at("launcher_process_info")(
                io::Error::last_os_error(),
            ));
        }
        if count != n {
            return Err(crate::at("launcher_process_info_size")(denied()));
        }
        let info = unsafe { info.assume_init() };
        if info.pbsi_pid != child || info.pbsi_ppid <= 1 {
            return Err(crate::at("launcher_ancestry")(denied()));
        }
        if info.pbsi_ppid == pid as u32 {
            s.write_all(&std::process::id().to_be_bytes())?;
            return s.write_all(&child.to_be_bytes());
        }
        child = info.pbsi_ppid;
    }
    Err(crate::at("launcher_ancestry")(denied()))
}
pub(super) fn verify_worker(s: &mut UnixStream, launcher: u32) -> io::Result<bool> {
    let (uid, pid) = peer(s)?;
    if uid != 0 {
        return Ok(false);
    }
    let mut ids = [0; 8];
    s.read_exact(&mut ids)?;
    Ok(ids[..4] == pid.to_be_bytes() && ids[4..] == launcher.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_binds_both_socket_endpoints() -> io::Result<()> {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(io::Error::other)?;
        let name = blake3::hash(&seed).to_hex();
        let (listener, _endpoint) = bind(&name)?;
        let a = UnixStream::connect_addr(&addr(&name)?)?;
        let (b, _) = listener.accept()?;
        for s in [&a, &b] {
            assert_eq!(
                peer(s)?,
                (
                    rustix::process::getuid().as_raw(),
                    std::process::id() as i32
                )
            );
        }
        Ok(())
    }
}
