use super::*;
use std::fs::{self as stdfs, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> io::Result<Self> {
        let mut name = [0; 16];
        getrandom::fill(&mut name).map_err(io::Error::other)?;
        let dir = std::env::temp_dir().join(format!(
            "situ-elevation-test-{}",
            blake3::hash(&name).to_hex()
        ));
        DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
    fn worker(
        &self,
        ops: Vec<Operation>,
    ) -> io::Result<(UnixStream, thread::JoinHandle<io::Result<()>>)> {
        let (mut app, mut worker) = UnixStream::pair()?;
        configure(&app)?;
        configure(&worker)?;
        let frame = plan::encode(&ops, [9; 32])?;
        let approved = blake3::hash(&frame);
        let dir = File::open(&self.0)?;
        let task = thread::spawn(move || {
            let received = plan::receive(&mut worker, approved)?;
            serve_managed(
                &mut worker,
                &plan::decode(&received)?,
                dir,
                getuid().as_raw(),
            )
        });
        plan::send(&mut app, &frame)?;
        Ok((app, task))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = stdfs::remove_dir_all(&self.0);
    }
}
fn private(p: &Path) -> io::Result<File> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(b"before")?;
    File::open(p)
}

#[test]
fn checked_replacement_is_atomic_and_stale_dispatch_stops() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let first = fixture.0.join("first");
    let second = fixture.0.join("second");
    let mut old = private(&first)?;
    private(&second)?;
    let ops = ["first", "second"].map(|name| Operation::ReplacePrivateFile {
        path: format!("/etc/situ/managed/{name}").into(),
        expected_blake3: *blake3::hash(b"before").as_bytes(),
        bytes: b"after".to_vec(),
    });
    let (mut app, worker) = fixture.worker(ops.into())?;
    plan::expect(&mut app, b'R')?;
    app.write_all(b"IN")?;
    for bytes in [&b"before"[..], b"after"] {
        assert_eq!(
            plan::state(&mut app)?,
            FileState::PrivateFile {
                len: bytes.len() as u64,
                blake3: *blake3::hash(bytes).as_bytes()
            }
        );
    }
    let mut held = Vec::new();
    old.read_to_end(&mut held)?;
    assert_eq!(held, b"before");
    assert_eq!(stdfs::read(first)?, b"after");
    stdfs::write(&second, b"changed")?;
    app.write_all(b"N")?;
    assert!(plan::state(&mut app).is_err());
    assert_eq!(
        worker.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(stdfs::read(second)?, b"changed");
    assert_eq!(stdfs::read_dir(&fixture.0)?.count(), 2);
    Ok(())
}

#[test]
fn same_digest_on_a_different_inode_is_not_the_approved_file() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let target = fixture.0.join("settings");
    let substitute = fixture.0.join("substitute");
    private(&target)?;
    private(&substitute)?;
    let (mut app, worker) = fixture.worker(vec![Operation::ReplacePrivateFile {
        path: "/etc/situ/managed/settings".into(),
        expected_blake3: *blake3::hash(b"before").as_bytes(),
        bytes: b"after".to_vec(),
    }])?;
    plan::expect(&mut app, b'R')?;
    stdfs::rename(substitute, &target)?;
    app.write_all(b"N")?;
    assert!(plan::state(&mut app).is_err());
    assert_eq!(
        worker.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(stdfs::read(target)?, b"before");
    Ok(())
}

#[test]
fn aliased_tail_blocks_readiness_and_earlier_creation() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let orig = fixture.0.join("source");
    private(&orig)?;
    for name in ["hard", "symbolic"] {
        let dest = fixture.0.join(name);
        if name == "hard" {
            stdfs::hard_link(&orig, &dest)?;
        } else {
            symlink(&orig, &dest)?;
        }
        let (mut app, worker) = fixture.worker(vec![
            Operation::CreatePrivateFile {
                path: "/etc/situ/managed/first".into(),
                bytes: b"not published".to_vec(),
            },
            Operation::InspectPrivateFile {
                path: format!("/etc/situ/managed/{name}").into(),
            },
        ])?;
        assert!(plan::expect(&mut app, b'R').is_err());
        assert!(worker.join().unwrap().is_err());
        assert!(!fixture.0.join("first").try_exists()?);
        stdfs::remove_file(dest)?;
    }
    Ok(())
}
