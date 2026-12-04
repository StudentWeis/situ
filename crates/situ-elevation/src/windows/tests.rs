use super::*;

#[test]
#[ignore = "explicit disposable Windows guest only"]
fn registry_policy_refuses_unprotected_and_link_valued_keys() -> io::Result<()> {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, REG_CREATED_NEW_KEY},
    };
    assert_eq!(
        std::env::var("SITU_DISPOSABLE_REGISTRY_TEST").as_deref(),
        Ok("1")
    );
    let mut seed = [0; 16];
    getrandom::fill(&mut seed).map_err(io::Error::other)?;
    let name = format!(
        "Software\\\\SituPolicyTest-{}",
        blake3::hash(&seed).to_hex()
    );
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let (key, disposition) = root.create_subkey(&name)?;
    assert_eq!(disposition, REG_CREATED_NEW_KEY);
    let result = (|| -> io::Result<()> {
        assert!(policy::registry_permissions(&key, true).is_err());
        key.set_value("SymbolicLinkValue", &"not a target")?;
        assert!(policy::registry_permissions(&key, false).is_err());
        Ok(())
    })();
    drop(key);
    root.delete_subkey(&name)?;
    result
}

#[test]
#[ignore = "requires explicit high-integrity disposable VM provisioning; not UAC acceptance"]
fn provisioned_machine_data_accepts_only_the_approved_value() -> io::Result<()> {
    use crate::registry::{DwordEdit, Outcome, open_machine_data};
    use windows_sys::Win32::System::Registry::*;
    use winreg::RegKey;
    if std::env::var("SITU_DISPOSABLE_MACHINE_REGISTRY_TEST").as_deref()
        != Ok("provision-empty-key")
    {
        return Err(denied());
    }
    let software = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_options_flags(
        "SOFTWARE",
        REG_OPTION_OPEN_LINK,
        KEY_READ | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
    )?;
    policy::registry_permissions(&software, false)?;
    let descriptor = sd("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)")?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let (mut raw, mut disp) = (null_mut(), 0);
    let name = "SituManagedData";
    let rc = unsafe {
        RegCreateKeyExW(
            software.raw_handle(),
            wide(name).as_ptr(),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            &attrs,
            &mut raw,
            &mut disp,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let leaf = RegKey::predef(raw);
    if disp != REG_CREATED_NEW_KEY {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing existing machine key",
        ));
    }
    let result = (|| -> io::Result<()> {
        let key = open_machine_data()?;
        let mut batch = key.prepare(vec![DwordEdit::new("approved", None, Some(42))?])?;
        if batch.dispatch_next() != Some(Outcome::Verified)
            || leaf.get_value::<u32, _>("approved")? != 42
        {
            return Err(denied());
        }
        if key
            .prepare(vec![DwordEdit::new("approved", Some(7), None)?])
            .is_ok()
            || leaf.get_value::<u32, _>("approved")? != 42
        {
            return Err(denied());
        }
        let mut batch = key.prepare(vec![DwordEdit::new("approved", Some(42), None)?])?;
        if batch.dispatch_next() != Some(Outcome::Verified)
            || !matches!(leaf.get_raw_value("approved"), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            return Err(denied());
        }
        // Exercise the worker's decoded plan; this fixture supplies the admin
        // token directly, not via UAC. Neither inspect nor next carries arguments.
        struct ChannelFixture {
            input: io::Cursor<Vec<u8>>,
            replies: Vec<u8>,
        }
        impl Read for ChannelFixture {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                self.input.read(b)
            }
        }
        impl Write for ChannelFixture {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.replies.write(b)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let id = [19; 32];
        let op = Operation::MachineDword {
            name: "approved".into(),
            op_id: id,
            expected: crate::registry::value_digest(None),
            desired: Some(17),
        };
        let frame = plan::encode(&[op], [33; 32])?;
        let mut ch = ChannelFixture {
            input: io::Cursor::new(b"IN".to_vec()),
            replies: vec![],
        };
        plan::serve_files(
            &mut ch,
            &plan::decode(&frame)?,
            |_| Err(denied()),
            |_, _, _| Err(denied()),
        )?;
        let mut replies = ch.replies.as_slice();
        plan::expect(&mut replies, b'R')?;
        for verified in [false, true] {
            if plan::state(&mut replies)?
                != (FileState::MachineIntent {
                    op_id: id,
                    verified,
                })
            {
                return Err(denied());
            }
        }
        if !replies.is_empty() || leaf.get_value::<u32, _>("approved")? != 17 {
            return Err(denied());
        }
        Ok(())
    })();
    drop(leaf);
    // Never recursively delete a policy subtree, and never delete on preexisting disposition.
    software.delete_subkey_with_flags(name, KEY_WOW64_64KEY)?;
    result
}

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
