use super::{FileState, Operation, denied, plan};
use rustix::{
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
    process::{geteuid, getuid},
};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "macos")]
use crate::darwin::{WORKER, addr, bind, installation, local, verify_app, verify_worker};
#[cfg(target_os = "linux")]
use std::os::unix::net::{SocketAddr, UnixListener};
#[cfg(target_os = "linux")]
use {
    rustix::net::sockopt::socket_peercred,
    std::os::{fd::AsRawFd, linux::net::SocketAddrExt},
};
#[cfg(target_os = "linux")]
const WORKER: &str = "/usr/bin/situ-elevation-worker";
const WAIT: Duration = Duration::from_secs(120);

// Only local Linux filesystems with kernel-enforced Unix ownership and ACL
// masks. Do not infer a trust boundary from synthetic modes on a network FS.
#[cfg(target_os = "linux")]
fn local(fd: &impl std::os::fd::AsFd) -> io::Result<()> {
    match fs::fstatfs(fd)?.f_type as u32 {
        0xef53 | 0x58465342 | 0x9123683e | 0x01021994 => Ok(()), // ext, XFS, Btrfs, tmpfs
        _ => Err(denied()),
    }
}

pub(crate) fn directory(parts: &[&str]) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut dir = fs::open("/", flags, Mode::empty())?;
    for component in std::iter::once(None).chain(parts.iter().map(Some)) {
        if let Some(part) = component {
            dir = fs::openat(&dir, *part, flags, Mode::empty())?;
        }
        local(&dir)?;
        let st = fs::fstat(&dir)?;
        if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
            return Err(denied());
        }
    }
    Ok(dir.into())
}

#[cfg(target_os = "linux")]
fn installation() -> io::Result<&'static str> {
    let bin = directory(&["usr", "bin"])?;
    // Ubuntu selects its sudo implementation through two root-managed links.
    // Accept only that layout or a regular /usr/bin/sudo; never use PATH or
    // follow an arbitrary chain. Execute the validated leaf, not the selector.
    let selector = fs::statat(&bin, "sudo", AtFlags::SYMLINK_NOFOLLOW)?;
    let (launcher, parent, leaf) = if FileType::from_raw_mode(selector.st_mode) == FileType::Symlink
    {
        if selector.st_uid != 0
            || fs::readlinkat(&bin, "sudo", Vec::new())?.as_bytes() != b"/etc/alternatives/sudo"
        {
            return Err(denied());
        }
        let alternatives = directory(&["etc", "alternatives"])?;
        let link = fs::statat(&alternatives, "sudo", AtFlags::SYMLINK_NOFOLLOW)?;
        if link.st_uid != 0 || FileType::from_raw_mode(link.st_mode) != FileType::Symlink {
            return Err(denied());
        }
        match fs::readlinkat(&alternatives, "sudo", Vec::new())?.as_bytes() {
            b"/usr/lib/cargo/bin/sudo" => (
                "/usr/lib/cargo/bin/sudo",
                directory(&["usr", "lib", "cargo", "bin"])?,
                "sudo",
            ),
            b"/usr/bin/sudo.ws" => ("/usr/bin/sudo.ws", bin.try_clone()?, "sudo.ws"),
            _ => return Err(denied()),
        }
    } else {
        ("/usr/bin/sudo", bin.try_clone()?, "sudo")
    };
    for (dir, name, worker) in [(parent, leaf, false), (bin, "situ-elevation-worker", true)] {
        let handle = fs::openat(
            &dir,
            name,
            OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        local(&handle)?;
        let st = fs::fstat(handle)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != 0
            || st.st_mode & 0o022 != 0
            || st.st_mode & 0o111 == 0
            || (worker && (st.st_mode & 0o6000 != 0 || st.st_nlink != 1))
        {
            return Err(denied());
        }
    }
    Ok(launcher)
}

pub(super) fn same_pin(a: &File, b: &File) -> io::Result<bool> {
    let a = fs::fstat(a)?;
    let b = fs::fstat(b)?;
    Ok((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
}
fn inspect(dir: &File, name: &str, owner: u32) -> io::Result<plan::Observation> {
    // Inspect the entry without opening a device/FIFO. Reopen only the pinned
    // regular inode for hashing, not a second lookup of the original name.
    #[cfg(target_os = "macos")]
    let flags = {
        match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => return Ok(plan::Observation::Absent),
            Ok(s) if FileType::from_raw_mode(s.st_mode) == FileType::RegularFile => {}
            Ok(_) => return Err(denied()),
            Err(e) => return Err(e.into()),
        }
        OFlags::RDONLY | OFlags::NONBLOCK
    };
    #[cfg(target_os = "linux")]
    let flags = OFlags::PATH;
    let pinned = match fs::openat(
        dir,
        name,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(plan::Observation::Absent),
        Err(e) => return Err(e.into()),
    };
    local(&pinned)?;
    let before = fs::fstat(&pinned)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || before.st_mode & 0o7777 != 0o600
        || before.st_uid != owner
        || before.st_nlink != 1
        || !(0..=plan::MAX_FRAME as i64).contains(&before.st_size)
    {
        return Err(denied());
    }
    #[cfg(target_os = "macos")]
    let mut data = File::from(pinned);
    #[cfg(target_os = "linux")]
    let mut data = File::from(fs::open(
        format!("/proc/self/fd/{}", pinned.as_raw_fd()),
        OFlags::CLOEXEC | OFlags::RDONLY | OFlags::NOATIME,
        Mode::empty(),
    )?);
    let mut hasher = blake3::Hasher::new();
    let len = io::copy(
        &mut (&mut data).take(plan::MAX_FRAME as u64 + 1),
        &mut hasher,
    )?;
    let after = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if before.st_dev != after.st_dev
        || before.st_ino != after.st_ino
        || before.st_ctime != after.st_ctime
        || before.st_ctime_nsec != after.st_ctime_nsec
        || before.st_size != after.st_size
        || len != before.st_size as u64
    {
        return Err(denied());
    }
    Ok(plan::Observation::File {
        pin: data,
        len,
        blake3: *hasher.finalize().as_bytes(),
    })
}

fn publish(
    dir: &File,
    entry: &plan::Entry<'_>,
    bytes: &[u8],
    owner: u32,
    pin: Option<File>,
) -> io::Result<FileState> {
    let name = entry.name;
    let mode = Mode::RUSR | Mode::WUSR;
    #[cfg(target_os = "linux")]
    if !entry.replaces() {
        let mut f = File::from(fs::openat(
            dir,
            ".",
            OFlags::TMPFILE | OFlags::CLOEXEC | OFlags::RDWR,
            mode,
        )?);
        fs::fchmod(&f, mode)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::linkat(&f, "", dir, name, AtFlags::EMPTY_PATH)?;
    } else {
        stage(dir, entry, bytes, mode, owner, pin)?;
    }
    #[cfg(target_os = "macos")]
    stage(dir, entry, bytes, mode, owner, pin)?;
    dir.sync_all()?;
    let result = inspect(dir, name, owner)?.state();
    if result
        != (FileState::PrivateFile {
            len: bytes.len() as u64,
            blake3: *blake3::hash(bytes).as_bytes(),
        })
    {
        return Err(denied());
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn addr(name: &str) -> io::Result<SocketAddr> {
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(denied());
    }
    SocketAddr::from_abstract_name(name.as_bytes())
}

// sudo can supervise through a monitor process. Bind root's credentials to
// *this* still-unreaped launch, without trusting a worker-supplied pid.
#[cfg(target_os = "linux")]
fn launched_peer(mut pid: u32, launcher: u32) -> io::Result<bool> {
    for _ in 0..8 {
        if pid == launcher {
            return Ok(true);
        }
        if pid <= 1 {
            break;
        }
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        pid = status
            .lines()
            .find_map(|s| s.strip_prefix("PPid:\t"))
            .and_then(|s| s.parse().ok())
            .ok_or_else(denied)?;
    }
    Ok(false)
}

fn stage(
    dir: &File,
    entry: &plan::Entry<'_>,
    bytes: &[u8],
    mode: Mode,
    owner: u32,
    pin: Option<File>,
) -> io::Result<()> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let tmp = format!(".situ-{}", blake3::hash(&seed).to_hex());
    let mut f = File::from(fs::openat(
        dir,
        tmp.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::WRONLY | OFlags::NOFOLLOW,
        mode,
    )?);
    let result = (|| -> io::Result<()> {
        local(&f)?;
        fs::fchmod(&f, mode)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        let observed = inspect(dir, entry.name, owner)?;
        entry.check(observed.state())?;
        if entry.replaces() {
            let before = fs::fstat(pin.as_ref().ok_or_else(denied)?)?;
            let now = fs::fstat(observed.handle()?)?;
            if (before.st_dev, before.st_ino) != (now.st_dev, now.st_ino) {
                return Err(denied());
            }
        }
        if entry.replaces() {
            fs::renameat(dir, tmp.as_str(), dir, entry.name)?;
        } else {
            fs::renameat_with(
                dir,
                tmp.as_str(),
                dir,
                entry.name,
                fs::RenameFlags::NOREPLACE,
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        fs::unlinkat(dir, tmp.as_str(), AtFlags::empty())?;
    }
    result
}

#[cfg(target_os = "linux")]
fn bind(name: &str) -> io::Result<(UnixListener, ())> {
    Ok((UnixListener::bind_addr(&addr(name)?)?, ()))
}

#[cfg(target_os = "linux")]
fn verify_app(stream: &mut UnixStream, uid: u32, pid: i32) -> io::Result<()> {
    let peer = socket_peercred(&*stream)?;
    if peer.uid.as_raw() != uid || peer.pid.as_raw_pid() != pid {
        return Err(denied());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_worker(s: &mut UnixStream, launcher: u32) -> io::Result<bool> {
    let peer = socket_peercred(&*s)?;
    Ok(peer.uid.is_root() && launched_peer(peer.pid.as_raw_pid() as u32, launcher)?)
}

// A per-syscall idle timeout alone can be extended indefinitely by partial
// frames. Bound the absolute lifetime of this authorization as well.
struct LeaseStream {
    socket: UnixStream,
    expires: Instant,
}

impl LeaseStream {
    fn timeout(&self) -> io::Result<Duration> {
        self.expires
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .map(|d| d.min(WAIT))
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "elevation lease expired"))
    }
}

impl Read for LeaseStream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.timeout()?))?;
        self.socket.read(b)
    }
}
impl Write for LeaseStream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.timeout()?))?;
        self.socket.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn configure(stream: &UnixStream) -> io::Result<()> {
    // On Darwin an accepted socket inherits O_NONBLOCK from the listener.
    // Only accept is polled; authenticated frames use bounded blocking I/O.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))
}

pub(super) fn worker_main() -> io::Result<()> {
    if !geteuid().is_root() || !getuid().is_root() {
        return Err(crate::at("worker_credentials")(denied()));
    }
    let uid = env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|u| *u != 0)
        .ok_or_else(|| crate::at("sudo_caller_uid")(denied()))?;
    let mut args = env::args_os().skip(1);
    let mut arg = || {
        args.next()
            .and_then(|s| s.into_string().ok())
            .ok_or_else(denied)
    };
    let address = addr(&arg()?)?;
    let pid: i32 = arg()?.parse().map_err(|_| denied())?;
    let approval = blake3::Hash::from_hex(arg()?).map_err(|_| denied())?;
    if args.next().is_some() || pid <= 0 {
        return Err(denied());
    }
    #[cfg(target_os = "linux")]
    {
        installation()?;
        let self_image = fs::stat("/proc/self/exe")?;
        let installed = fs::stat(WORKER)?;
        if (self_image.st_dev, self_image.st_ino) != (installed.st_dev, installed.st_ino) {
            return Err(denied());
        }
    }
    let mut stream = UnixStream::connect_addr(&address).map_err(crate::at("worker_connect"))?;
    configure(&stream).map_err(crate::at("worker_socket_options"))?;
    #[cfg(target_os = "linux")]
    verify_app(&mut stream, uid, pid).map_err(crate::at("caller_identity"))?;
    #[cfg(target_os = "macos")]
    verify_app(&mut stream, uid, pid)?;
    let mut stream = LeaseStream {
        socket: stream,
        expires: Instant::now() + Duration::from_secs(300),
    };
    let frame = plan::receive(&mut stream, approval).map_err(crate::at("plan_receive"))?;
    let entries = plan::decode(&frame).map_err(crate::at("plan_decode"))?;
    #[cfg(target_os = "macos")]
    let dir = directory(&["private", "etc", "situ", "managed"])
        .map_err(crate::at("managed_directory"))?;
    #[cfg(target_os = "linux")]
    let dir = directory(&["etc", "situ", "managed"]).map_err(crate::at("managed_directory"))?;
    serve_managed(&mut stream, &entries, dir, 0).map_err(|error| {
        if crate::authorization_failure(&error).0 == "authorize" {
            crate::at("file_protocol")(error)
        } else {
            error
        }
    })
}

fn serve_managed(
    stream: &mut (impl Read + Write),
    entries: &[plan::Entry<'_>],
    dir: File,
    owner: u32,
) -> io::Result<()> {
    fs::flock(&dir, fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|e| crate::at("directory_lock")(e.into()))?;
    plan::serve_files(
        stream,
        entries,
        |name| inspect(&dir, name, owner).map_err(crate::at("file_inspection")),
        |entry, bytes, pin| {
            publish(&dir, entry, bytes, owner, pin).map_err(crate::at("file_publication"))
        },
    )
}

struct Launcher(Option<Child>);
impl Drop for Launcher {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            // The worker has no child processes. Closing its socket, not the
            // caller's ability to signal a privileged process, ends its lease.
            let _ = child.kill();
            let _ = thread::Builder::new()
                .name("situ-sudo-reap".into())
                .spawn(move || child.wait());
        }
    }
}

pub(super) struct Client {
    stream: UnixStream,
    left: usize,
    _launcher: Launcher,
}

impl Client {
    pub(super) fn authorize(ops: Vec<Operation>) -> io::Result<Self> {
        if getuid().is_root() || getuid() != geteuid() {
            return Err(denied());
        }
        let mut seed = [0; 64];
        getrandom::fill(&mut seed).map_err(io::Error::other)?;
        let frame = plan::encode(&ops, seed[..32].try_into().map_err(|_| denied())?)?;
        let name = blake3::hash(&seed[32..]).to_hex().to_string();
        let digest = blake3::hash(&frame).to_hex().to_string();
        #[cfg(target_os = "linux")]
        let launcher = installation()?;
        #[cfg(target_os = "macos")]
        let launcher = {
            installation()?;
            "/usr/bin/sudo"
        };
        let (listener, _endpoint) = bind(&name)?;
        listener.set_nonblocking(true)?;
        let child = Command::new(launcher)
            .args([
                "-k",
                "-u",
                "root",
                "--",
                WORKER,
                &name,
                &std::process::id().to_string(),
                &digest,
            ])
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        let launcher_pid = child.id();
        let mut launcher = Launcher(Some(child));
        let start = Instant::now();
        let mut stream = loop {
            if start.elapsed() >= WAIT
                || launcher
                    .0
                    .as_mut()
                    .ok_or_else(denied)?
                    .try_wait()?
                    .is_some()
            {
                return Err(denied());
            }
            match listener.accept() {
                Ok((mut s, _)) => {
                    configure(&s)?;
                    if verify_worker(&mut s, launcher_pid)? {
                        break s;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(e) => return Err(e),
            }
        };
        configure(&stream)?;
        plan::send(&mut stream, &frame)?;
        plan::expect(&mut stream, b'R')?;
        Ok(Self {
            stream,
            left: ops.len(),
            _launcher: launcher,
        })
    }
    pub(super) fn request(&mut self, advance: bool) -> io::Result<FileState> {
        if self.left == 0 {
            return Err(denied());
        }
        let remaining = std::mem::take(&mut self.left);
        let result = self
            .stream
            .write_all(if advance { b"N" } else { b"I" })
            .and_then(|()| plan::state(&mut self.stream));
        if result.is_ok() {
            self.left = remaining - usize::from(advance);
        } else {
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        result
    }
}

#[cfg(test)]
#[path = "unix_tests.rs"]
mod tests;

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}
