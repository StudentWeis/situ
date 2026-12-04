//! Fixed local NTFS installation and an authenticated, single-instance pipe.
use crate::{FileState, Operation, denied, plan};
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{JobObjects::*, Pipes::*, Threading::*},
    UI::Shell::*,
};
#[path = "windows/policy.rs"]
mod policy;
pub(super) use policy::registry_permissions;
pub(super) fn same_pin(a: &std::fs::File, b: &std::fs::File) -> io::Result<bool> {
    Ok(policy::file_id(a)? == policy::file_id(b)?)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn ok(result: i32) -> io::Result<()> {
    if result != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
fn owned(h: HANDLE) -> io::Result<File> {
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_handle(h) })
    }
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}
fn sd(s: &str) -> io::Result<Local> {
    let mut p = null_mut();
    ok(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(s).as_ptr(),
            1,
            &mut p,
            null_mut(),
        )
    })?;
    Ok(Local(p))
}
impl Local {
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
fn sid(p: PSID) -> io::Result<String> {
    let mut out = null_mut();
    ok(unsafe { ConvertSidToStringSidW(p, &mut out) })?;
    let _allocation = Local(out.cast());
    let mut n = 0;
    while n < 256 && unsafe { *out.add(n) } != 0 {
        n += 1;
    }
    if n == 256 {
        return Err(denied());
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(out, n) }).map_err(|_| denied())
}
fn token(proc: HANDLE) -> io::Result<File> {
    let mut h = null_mut();
    ok(unsafe { OpenProcessToken(proc, TOKEN_QUERY, &mut h) })?;
    owned(h)
}
fn elevated(token: &File) -> io::Result<bool> {
    let mut v = TOKEN_ELEVATION::default();
    let mut n = 0;
    ok(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut v as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut n,
        )
    })?;
    if n as usize != size_of::<TOKEN_ELEVATION>() {
        return Err(denied());
    }
    Ok(v.TokenIsElevated != 0)
}
fn user(token: &File) -> io::Result<String> {
    let mut buf = [0usize; 128];
    let mut n = 0;
    ok(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut n,
        )
    })?;
    if (n as usize) < size_of::<TOKEN_USER>() {
        return Err(denied());
    }
    sid(unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid })
}
fn created(h: HANDLE) -> io::Result<u64> {
    let (mut c, mut x, mut k, mut u) = Default::default();
    ok(unsafe { GetProcessTimes(h, &mut c, &mut x, &mut k, &mut u) })?;
    Ok(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
}
fn alive(h: HANDLE) -> io::Result<()> {
    if unsafe { WaitForSingleObject(h, 0) } == WAIT_TIMEOUT {
        Ok(())
    } else {
        Err(denied())
    }
}
fn pipe_name(id: &str) -> io::Result<Vec<u16>> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(denied());
    }
    Ok(wide(&format!(r"\\.\pipe\situ-{id}")))
}

fn listener(pname: &[u16], t: &File) -> io::Result<File> {
    let security = sd(&format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{})",
        user(t)?
    ))?;
    owned(unsafe {
        CreateNamedPipeW(
            pname.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            &security.attributes(),
        )
    })
}
fn connected(pipe: &File, worker: &File) -> io::Result<()> {
    wait_for_connection(pipe, worker).map_err(crate::at("worker_connect"))?;
    verify_client_pid(pipe, worker).map_err(crate::at("worker_identity"))
}
fn verify_client_pid(pipe: &File, worker: &File) -> io::Result<()> {
    let handle = worker.as_raw_handle();
    let pid = unsafe { GetProcessId(handle) };
    if pid == 0 {
        return Err(denied());
    }
    let mut peer = 0;
    ok(unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut peer) })?;
    if peer != pid {
        return Err(denied());
    }
    alive(handle)
}
fn wait_for_connection(pipe: &File, worker: &File) -> io::Result<()> {
    let handle = worker.as_raw_handle();
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        alive(handle)?;
        if Instant::now() >= end {
            return Err(denied());
        }
        if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } != 0 {
            // In NOWAIT mode the first success can mean only 'listening'.
            // The connected instance subsequently reports PIPE_CONNECTED.
            continue;
        }
        match unsafe { GetLastError() } {
            ERROR_PIPE_CONNECTED => break,
            ERROR_PIPE_LISTENING => thread::sleep(Duration::from_millis(10)),
            _ => return Err(io::Error::last_os_error()),
        }
    }
    Ok(())
}
fn connect(pname: &[u16], pid: u32) -> io::Result<File> {
    // Never allow the lower-integrity pipe server to impersonate this worker.
    let pipe = owned(unsafe {
        CreateFileW(
            pname.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    })?;
    let mut server = 0;
    ok(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) })?;
    if server != pid {
        return Err(denied());
    }
    Ok(pipe)
}

// PIPE_NOWAIT on the server bounds the unauthenticated accept and partial I/O.
// A zero-length write can mean the kernel pipe buffer is full in byte mode.
struct Channel {
    pipe: File,
    worker: File,
    end: Instant,
}
impl Channel {
    fn retry(&self) -> io::Result<()> {
        alive(self.worker.as_raw_handle())?;
        if Instant::now() >= self.end {
            return Err(denied());
        }
        thread::sleep(Duration::from_millis(5));
        Ok(())
    }
}
impl Read for Channel {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.pipe.read(b) {
                Ok(0) => self.retry()?,
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => self.retry()?,
                r => return r,
            }
        }
    }
}
impl Write for Channel {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        loop {
            match self.pipe.write(b) {
                Ok(0) => self.retry()?,
                Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => self.retry()?,
                r => return r,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(super) struct Client {
    channel: Option<Channel>,
    left: usize,
}
impl Client {
    pub(super) fn authorize(ops: Vec<Operation>) -> io::Result<Self> {
        let proc = unsafe { GetCurrentProcess() };
        let t = token(proc).map_err(crate::at("caller_token"))?;
        if elevated(&t).map_err(crate::at("caller_token"))? {
            return Err(crate::at("caller_already_elevated")(denied()));
        }
        let mut random = [0; 64];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let frame = plan::encode(&ops, random[..32].try_into().map_err(|_| denied())?)?;
        let id = blake3::hash(&random[32..]).to_hex();
        let pname = pipe_name(&id)?;
        let installed = policy::Installation::open().map_err(crate::at("installation"))?;
        let pipe = listener(&pname, &t).map_err(crate::at("pipe_listen"))?;
        let args = wide(&format!(
            "{} {} {} {}",
            id,
            std::process::id(),
            created(proc).map_err(crate::at("caller_identity"))?,
            blake3::hash(&frame).to_hex()
        ));
        let verb = wide("runas");
        let exe = wide(&installed.path);
        let cwd = wide(&installed.bin);
        let mut launch = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            lpVerb: verb.as_ptr(),
            lpFile: exe.as_ptr(),
            lpParameters: args.as_ptr(),
            lpDirectory: cwd.as_ptr(),
            ..Default::default()
        };
        ok(unsafe { ShellExecuteExW(&mut launch) }).map_err(crate::at("uac_launch"))?;
        let worker = owned(launch.hProcess).map_err(crate::at("worker_handle"))?;
        connected(&pipe, &worker)?;
        installed
            .verify_image(worker.as_raw_handle())
            .map_err(crate::at("worker_image"))?;
        let mut ch = Channel {
            pipe,
            worker,
            end: Instant::now() + Duration::from_secs(300),
        };
        plan::send(&mut ch, &frame).map_err(crate::at("plan_send"))?;
        plan::expect(&mut ch, b'R').map_err(crate::at("plan_ack"))?;
        Ok(Self {
            channel: Some(ch),
            left: ops.len(),
        })
    }
    pub(super) fn request(&mut self, advance: bool) -> io::Result<FileState> {
        if self.left == 0 {
            return Err(denied());
        }
        let mut ch = self.channel.take().ok_or_else(denied)?;
        ch.write_all(if advance { b"N" } else { b"I" })?;
        let state = plan::state(&mut ch)?;
        self.left -= usize::from(advance);
        if self.left != 0 {
            self.channel = Some(ch)
        }
        Ok(state)
    }
}

#[cfg(test)]
#[path = "windows/tests.rs"]
mod tests;

fn supervise(parent: File) -> io::Result<()> {
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    ok(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    })?;
    ok(unsafe { AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) })?;
    // Only the dedicated worker owns this non-inheritable job. Process exit on
    // EOF or protocol error closes it; no unprivileged caller needs job rights.
    thread::Builder::new()
        .name("situ-parent-watch".into())
        .spawn(move || {
            unsafe { WaitForSingleObject(parent.as_raw_handle(), 300_000) };
            drop(job);
            std::process::exit(1);
        })?;
    Ok(())
}
pub(super) fn worker_main() -> io::Result<()> {
    let me = unsafe { GetCurrentProcess() };
    if !elevated(&token(me)?)? {
        return Err(denied());
    }
    let installed = policy::Installation::open()?;
    installed.verify_image(me)?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [name, pid, birth, hash] = args.as_slice() else {
        return Err(denied());
    };
    let pname = pipe_name(name.to_str().ok_or_else(denied)?)?;
    let pid = pid
        .to_str()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(denied)?;
    let birth = birth
        .to_str()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(denied)?;
    let hash = blake3::Hash::from_hex(hash.to_str().ok_or_else(denied)?).map_err(|_| denied())?;
    let parent = owned(unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    })?;
    if created(parent.as_raw_handle())? != birth || elevated(&token(parent.as_raw_handle())?)? {
        return Err(denied());
    }
    alive(parent.as_raw_handle())?;
    let mut pipe = connect(&pname, pid)?;
    alive(parent.as_raw_handle())?;
    supervise(parent)?;
    let frame = plan::receive(&mut pipe, hash)?;
    let entries = plan::decode(&frame)?;
    let data = policy::Managed::open(&installed)?;
    plan::serve_files(
        &mut pipe,
        &entries,
        |name| data.inspect(name),
        |entry, bytes, pin| data.publish(entry, bytes, pin),
    )
}
