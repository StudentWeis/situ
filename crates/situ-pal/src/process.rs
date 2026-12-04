//! Run an approved native program in its own process group/job. Not an OS sandbox.
use std::{
    io,
    process::{Command, Output, Stdio},
    time::Duration,
};
const LIMIT: usize = 4 * 1024 * 1024;
pub fn run(cmd: Command, timeout: Duration) -> io::Result<Output> {
    run_with_input(cmd, timeout, None)
}
pub fn run_input(cmd: Command, timeout: Duration, input: &[u8]) -> io::Result<Output> {
    run_with_input(cmd, timeout, Some(input))
}
pub fn run_with_input(
    mut cmd: Command,
    timeout: Duration,
    input: Option<&[u8]>,
) -> io::Result<Output> {
    if timeout.is_zero() || timeout > Duration::from_secs(300) {
        return Err(io::Error::other("E_PROCESS_TIMEOUT_RANGE"));
    }
    // Unix uses an owned writer thread. Windows streams the borrowed slice and
    // also uses this path for secure publication of large files.
    #[cfg(unix)]
    if input.is_some_and(|b| b.len() > LIMIT) {
        return Err(io::Error::other("E_PROCESS_INPUT_LIMIT"));
    }
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    platform(cmd, timeout, input)
}
#[cfg(unix)]
fn platform(mut cmd: Command, timeout: Duration, input: Option<&[u8]>) -> io::Result<Output> {
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions as O, kill_process_group, waitid};
    use std::{
        io::{Read, Write},
        os::unix::process::CommandExt,
        thread,
        time::Instant,
    };
    fn read(r: impl Read) -> io::Result<Vec<u8>> {
        let mut b = Vec::new();
        r.take(LIMIT as u64 + 1).read_to_end(&mut b)?;
        if b.len() > LIMIT {
            return Err(io::Error::other("E_PROCESS_OUTPUT_LIMIT"));
        }
        Ok(b)
    }
    let mut child = cmd
        .process_group(0)
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("E_PROCESS_SPAWN: {e}")))?;
    let pid = Pid::from_raw(child.id() as i32).unwrap();
    let out = child.stdout.take().unwrap();
    let err = child.stderr.take().unwrap();
    let out = thread::spawn(move || read(out));
    let err = thread::spawn(move || read(err));
    let write = child.stdin.take().zip(input).map(|(mut pipe, b)| {
        let b = b.to_vec();
        thread::spawn(move || pipe.write_all(&b))
    });
    let start = Instant::now();
    let result = loop {
        // Do not reap until after signalling: the group ID cannot be recycled while its
        // leader remains waitable, even if a grandchild kept a pipe open after leader exit.
        match waitid(WaitId::Pid(pid), O::EXITED | O::NOHANG | O::NOWAIT) {
            Ok(Some(_)) => break Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => break Err(io::Error::from(e)),
            _ => {}
        }
        if start.elapsed() >= timeout {
            break Err(io::Error::other("E_PROCESS_TIMEOUT"));
        }
        thread::sleep(Duration::from_millis(5));
    };
    if result.is_err() {
        let _ = kill_process_group(pid, Signal::TERM);
        thread::sleep(Duration::from_millis(50));
    }
    let signal = kill_process_group(pid, Signal::KILL).or_else(|e| {
        if e == rustix::io::Errno::SRCH {
            Ok(())
        } else {
            Err(e)
        }
    });
    if let Err(e) = signal {
        // Darwin can report EPERM when the only member left is the waitable zombie.
        // Reap that leader, then verify the group no longer exists, without signalling
        // a potentially recycled PID. A live or inaccessible group remains an error.
        if child.try_wait()?.is_none()
            || rustix::process::test_kill_process_group(pid) != Err(rustix::io::Errno::SRCH)
        {
            return Err(io::Error::other(format!("E_PROCESS_GROUP_KILL: {e}")));
        }
    }
    let status = child.wait()?;
    result?;
    while !out.is_finished()
        || !err.is_finished()
        || write.as_ref().is_some_and(|h| !h.is_finished())
    {
        if start.elapsed() >= timeout {
            return Err(io::Error::other("E_PROCESS_TIMEOUT"));
        }
        thread::sleep(Duration::from_millis(1));
    }
    let thread_err = |_| io::Error::other("E_PROCESS_PIPE");
    if let Some(w) = write {
        w.join().map_err(thread_err)??;
    }
    Ok(Output {
        status,
        stdout: out.join().map_err(thread_err)??,
        stderr: err.join().map_err(thread_err)??,
    })
}

#[cfg(windows)]
fn platform(cmd: Command, timeout: Duration, input: Option<&[u8]>) -> io::Result<Output> {
    use process_wrap::tokio::{CommandWrap, JobObject, KillOnDrop};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
        runtime::Builder,
    };
    if !std::path::Path::new(cmd.get_program())
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"))
    {
        return Err(io::Error::other("E_EXEC_NATIVE_REQUIRED"));
    }
    async fn read(r: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
        let mut b = Vec::new();
        r.take(LIMIT as u64 + 1).read_to_end(&mut b).await?;
        if b.len() > LIMIT {
            return Err(io::Error::other("E_PROCESS_OUTPUT_LIMIT"));
        }
        Ok(b)
    }
    std::thread::scope(|s| {
        s.spawn(move || {
            let rt = Builder::new_current_thread().enable_all().build()?;
            rt.block_on(async move {
                let c = tokio::process::Command::from(cmd);
                let mut child = CommandWrap::from(c)
                    .wrap(KillOnDrop)
                    .wrap(JobObject)
                    .spawn()?;
                let o = child.stdout().take().unwrap();
                let e = child.stderr().take().unwrap();
                let stdin = child.stdin().take();
                let exec = child.wait();
                let write = async {
                    if let Some((mut p, b)) = stdin.zip(input) {
                        p.write_all(b).await?;
                    }
                    Ok(())
                };
                let (status, stdout, stderr, ()) = tokio::time::timeout(timeout, async {
                    tokio::try_join!(exec, read(o), read(e), write)
                })
                .await
                .map_err(|_| io::Error::other("E_PROCESS_TIMEOUT"))??;
                Ok(Output {
                    status,
                    stdout,
                    stderr,
                })
            })
        })
        .join()
        .map_err(|_| io::Error::other("E_PROCESS_RUNTIME"))?
    })
}
