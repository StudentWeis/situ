use super::*;
use std::fs::{self as stdfs, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};

#[test]
fn handshake_socket_waits_for_peer_data() -> io::Result<()> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let name = blake3::hash(&seed).to_hex();
    let (listener, _endpoint) = bind(&name)?;
    listener.set_nonblocking(true)?;
    let mut peer = UnixStream::connect_addr(&addr(&name)?)?;
    let (mut stream, _) = listener.accept()?;
    configure(&stream)?;
    assert!(!fs::fcntl_getfl(&stream)?.contains(OFlags::NONBLOCK));
    let sender = thread::spawn(move || peer.write_all(b"ready"));
    let mut data = [0; 5];
    stream.read_exact(&mut data)?;
    sender.join().unwrap()?;
    assert_eq!(&data, b"ready");
    Ok(())
}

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
fn approved_fields_merge_latest_unowned_data_but_refuse_owned_drift() -> io::Result<()> {
    use crate::{JsonChange, JsonField};
    use serde_json::json;
    let fixture = Fixture::new()?;
    let path = fixture.0.join("settings");
    private(&path)?;
    let patch = || Operation::PatchPrivateFields {
        format: crate::FieldFormat::Json,
        path: "/etc/situ/managed/settings".into(),
        fields: vec![JsonField {
            path: vec!["owned".into()],
            expected: *blake3::Hash::from_hex(situ_core::document::fingerprint(&Some(json!(1))))
                .unwrap()
                .as_bytes(),
            change: JsonChange::Set(json!(2)),
        }],
    };
    for stale in [false, true] {
        stdfs::write(&path, br#"{"owned":1,"external":0}"#)?;
        let (mut app, worker) = fixture.worker(vec![patch()])?;
        plan::expect(&mut app, b'R')?;
        let latest = json!({"owned": if stale {9} else {1}, "external":7}).to_string();
        stdfs::write(&path, &latest)?;
        app.write_all(b"N")?;
        if stale {
            assert!(plan::state(&mut app).is_err());
            assert!(worker.join().unwrap().is_err());
            assert_eq!(stdfs::read_to_string(&path)?, latest);
        } else {
            let state = plan::state(&mut app)?;
            worker.join().unwrap()?;
            let bytes = stdfs::read(&path)?;
            assert_eq!(
                state,
                FileState::PrivateFile {
                    len: bytes.len() as u64,
                    blake3: *blake3::hash(&bytes).as_bytes()
                }
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes)?,
                json!({"owned":2,"external":7})
            );
        }
    }
    Ok(())
}

#[test]
fn declared_field_format_is_bound_before_readiness() -> io::Result<()> {
    use crate::{FieldFormat, JsonChange, JsonField};
    use serde_json::json;
    let fix = Fixture::new()?;
    let p = fix.0.join("prefs");
    private(&p)?;
    for (format, src, comment) in [
        (
            FieldFormat::Jsonc,
            "{\n// keep me\n\"owned\":1,\n}",
            "// keep me",
        ),
        (FieldFormat::Toml, "# keep me\nowned = 1\n", "# keep me"),
    ] {
        stdfs::write(&p, src)?;
        let patch = |fmt| Operation::PatchPrivateFields {
            format: fmt,
            path: "/etc/situ/managed/prefs".into(),
            fields: vec![JsonField {
                path: vec!["owned".into()],
                expected: *blake3::Hash::from_hex(situ_core::document::fingerprint(&Some(json!(
                    1
                ))))
                .unwrap()
                .as_bytes(),
                change: JsonChange::Set(json!(2)),
            }],
        };
        let (mut ch, worker) = fix.worker(vec![patch(FieldFormat::Json)])?;
        assert!(plan::expect(&mut ch, b'R').is_err());
        assert!(worker.join().unwrap().is_err());
        assert_eq!(stdfs::read_to_string(&p)?, src);
        let (mut ch, worker) = fix.worker(vec![patch(format)])?;
        plan::expect(&mut ch, b'R')?;
        ch.write_all(b"N")?;
        plan::state(&mut ch)?;
        worker.join().unwrap()?;
        let actual = stdfs::read_to_string(&p)?;
        assert!(actual.contains(comment));
        let fmt = match format {
            FieldFormat::Toml => situ_core::document::Format::Toml,
            _ => situ_core::document::Format::Jsonc,
        };
        let value = situ_core::document::edit(
            fmt,
            &actual,
            &situ_core::document::Selector::Field(vec!["owned".into()]),
            None,
            None,
            false,
        )
        .unwrap()
        .0;
        assert_eq!(value, Some(json!(2)));
    }
    Ok(())
}

#[test]
fn private_blocks_preserve_outside_bytes_and_reject_foreign_nesting() -> io::Result<()> {
    use crate::{BlockChange, TextBlock};
    let fix = Fixture::new()?;
    let p = fix.0.join("notes");
    private(&p)?;
    let patch = || Operation::PatchPrivateBlocks {
        path: "/etc/situ/managed/notes".into(),
        blocks: vec![TextBlock {
            prefix: "#".into(),
            marker: "mine".into(),
            expected: *blake3::Hash::from_hex(situ_core::document::fingerprint(&Some(
                "old".into(),
            )))
            .unwrap()
            .as_bytes(),
            change: BlockChange::Set("new".into()),
        }],
    };
    let src = "\u{feff}header\r\n# >>> mine\r\nold\r\n# <<< mine\r\n";
    stdfs::write(&p, src)?;
    let (mut ch, worker) = fix.worker(vec![patch()])?;
    plan::expect(&mut ch, b'R')?;
    let latest = format!("{src}other\r\n");
    stdfs::write(&p, &latest)?;
    ch.write_all(b"N")?;
    plan::state(&mut ch)?;
    worker.join().unwrap()?;
    assert_eq!(stdfs::read_to_string(&p)?, latest.replace("old", "new"));
    for rejected in [
        src.replace("old", "drift"),
        format!(
            "# >>> outer\n{}# <<< outer\n",
            src.trim_start_matches('\u{feff}')
        ),
    ] {
        stdfs::write(&p, &rejected)?;
        let (mut ch, worker) = fix.worker(vec![patch()])?;
        assert!(plan::expect(&mut ch, b'R').is_err());
        assert!(worker.join().unwrap().is_err());
        assert_eq!(stdfs::read_to_string(&p)?, rejected);
    }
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
