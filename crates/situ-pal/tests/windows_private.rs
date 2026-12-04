#![cfg(windows)]

use std::{fs::File, io, os::windows::fs::OpenOptionsExt};
use winapi::um::winnt::{READ_CONTROL, WRITE_DAC};
use windows_permissions::{
    LocalBox, SecurityDescriptor,
    constants::{SeObjectType::SE_FILE_OBJECT, SecurityInformation as Info},
    utilities::current_process_sid,
    wrappers,
};

fn dacl(sd: &SecurityDescriptor) -> io::Result<String> {
    wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(sd, Info::Dacl)?
        .into_string()
        .map_err(|_| io::Error::other("invalid SDDL"))
}

#[test]
fn publication_sets_protected_full_control_for_only_the_approved_sids() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("published");
    situ_pal::publish_private(&path, b"private", false)?;
    assert!(situ_pal::is_private(&path)?);

    let sd = wrappers::GetSecurityInfo(&File::open(path)?, SE_FILE_OBJECT, Info::Dacl)?;
    let actual = dacl(&sd)?;
    let (flags, entries) = actual.split_once('(').expect("nonempty DACL");
    assert!(flags.starts_with("D:P"));
    // Normalize SID aliases with Windows itself; rule order and duplicate principals
    // (when running as SYSTEM) do not change this allow-only DACL.
    let user = current_process_sid()?;
    let expected: LocalBox<SecurityDescriptor> =
        format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)").parse()?;
    let as_set = |s: &str| {
        s.split('(')
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        as_set(entries),
        as_set(dacl(&expected)?.split_once('(').unwrap().1)
    );
    Ok(())
}

#[test]
fn denied_claim_keeps_its_full_identity_across_hard_links() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("protected");
    let alias = dir.path().join("alias");
    drop(File::create_new(&path)?);
    std::fs::hard_link(&path, &alias)?;
    let (expected, links) = situ_pal::file_identity(&path)?;
    assert_eq!(links, 2);
    let mut file = File::options()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .open(&path)?;
    let old = wrappers::GetSecurityInfo(&file, SE_FILE_OBJECT, Info::Dacl)?;
    let denied: LocalBox<SecurityDescriptor> = "D:P(D;;FA;;;WD)".parse()?;
    let mut set_acl = |sd: &SecurityDescriptor| {
        wrappers::SetSecurityInfo(
            &mut file,
            SE_FILE_OBJECT,
            Info::Dacl | Info::ProtectedDacl,
            None,
            None,
            Some(wrappers::GetSecurityDescriptorDacl(sd)?.unwrap()),
            None,
        )
    };
    set_acl(&denied)?;
    let direct = situ_pal::file_identity(&path);
    let claims = [
        situ_pal::claim_identity(&path),
        situ_pal::claim_identity(&alias),
    ];
    set_acl(&old)?;
    assert_eq!(direct.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    for claim in claims {
        assert_eq!(claim?, expected);
    }
    Ok(())
}

#[test]
fn protected_acl_is_not_enough() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fixture");
    // access_mode replaces the normal file access mask. Create the file first,
    // then request only the rights needed to inspect and change its DACL.
    drop(File::create_new(&path).expect("create ACL fixture"));
    let mut file = File::options()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .open(&path)
        .expect("open fixture for DACL changes");
    let user = current_process_sid()?;
    // Change only this temporary file. The user retains full control throughout.
    for (rules, expected) in [
        // FileSystemRights.Read and Write in separate ACEs, without SYNCHRONIZE.
        ("(A;;0x20089;;;BA)(A;;0x116;;;BA)", true),
        ("(A;;FR;;;BA)", false),
        ("(A;;FA;;;BA)(A;;FR;;;WD)", false),
    ] {
        let sd: LocalBox<SecurityDescriptor> =
            format!("D:P(A;;FA;;;{user})(A;;FA;;;SY){rules}").parse()?;
        wrappers::SetSecurityInfo(
            &mut file,
            SE_FILE_OBJECT,
            Info::Dacl | Info::ProtectedDacl,
            None,
            None,
            Some(wrappers::GetSecurityDescriptorDacl(&sd)?.unwrap()),
            None,
        )
        .unwrap_or_else(|e| panic!("set fixture DACL {rules}: {e}"));
        let actual = situ_pal::is_private(&path)
            .unwrap_or_else(|e| panic!("is_private with DACL {rules}: {e}"));
        assert_eq!(actual, expected, "{rules}");
    }
    Ok(())
}
