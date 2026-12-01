use super::*;

fn endpoint() -> io::Result<(File, Vec<u16>)> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let name = pipe_name(&blake3::hash(&seed).to_hex())?;
    Ok((
        listener(&name, &token(unsafe { GetCurrentProcess() })?)?,
        name,
    ))
}

// Ordinary Windows user, no runas, job assignment, registry or managed directory.
#[test]
fn pipe_authenticates_server_and_rejects_wrong_identity() -> io::Result<()> {
    let (_listener, name) = endpoint()?;
    assert_eq!(
        connect(&name, 0).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    Ok(())
}

#[test]
fn pipe_disconnect_discards_undispatched_tail() -> io::Result<()> {
    let (pipe, name) = endpoint()?;
    let pid = std::process::id();
    let frame = plan::encode(
        &["first", "second"].map(|n| Operation::InspectPrivateFile {
            path: format!(r"C:\SituProtected\managed\{n}").into(),
        }),
        [7; 32],
    )?;
    let approved = blake3::hash(&frame);
    let worker = thread::spawn(move || -> io::Result<Vec<String>> {
        let mut peer = connect(&name, pid)?;
        let frame = plan::receive(&mut peer, approved)?;
        let mut consumed = Vec::new();
        let entries = plan::decode(&frame)?;
        let end = plan::serve(&mut peer, &entries, |entry, advance| {
            if advance {
                consumed.push(entry.name.to_owned());
            }
            Ok(FileState::Absent)
        });
        assert!(end.is_err());
        Ok(consumed)
    });
    let process = owned(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    })?;
    connected(&pipe, &process)?;
    let mut ch = Channel {
        pipe,
        worker: process,
        end: Instant::now() + Duration::from_secs(10),
    };
    plan::send(&mut ch, &frame)?;
    plan::expect(&mut ch, b'R')?;
    ch.write_all(b"N")?;
    assert_eq!(plan::state(&mut ch)?, FileState::Absent);
    drop(ch);
    assert_eq!(worker.join().unwrap()?, ["first"]);
    Ok(())
}
