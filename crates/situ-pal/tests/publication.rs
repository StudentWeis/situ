use situ_pal::*;
use std::fs;
#[cfg(unix)]
use std::path::Path;
use tempfile::tempdir;

#[test]
fn private_replace_never_splits_hardlinks_or_clobbers_on_create() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("ledger");
    publish_private(&p, b"one", false).unwrap();
    assert!(is_private(&p).unwrap());
    assert!(publish_private(&p, b"two", false).is_err());
    let alias = dir.path().join("alias");
    fs::hard_link(&p, &alias).unwrap();
    assert_eq!(file_identity(&p).unwrap(), file_identity(&alias).unwrap());
    assert_eq!(file_identity(&p).unwrap().1, 2);
    assert!(publish_private(&p, b"other", true).is_err());
    assert_eq!(fs::read(&alias).unwrap(), b"one");
    fs::remove_file(alias).unwrap();
    publish_private(&p, b"three", true).unwrap();
    assert_eq!(fs::read(&p).unwrap(), b"three");
    assert!(is_private(&p).unwrap());
}
#[cfg(target_os = "macos")]
#[test]
fn private_entry_spelling_does_not_require_reading_file_contents() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let p = dir.path().join("PrivateFile");
    fs::write(&p, b"private").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    let expected = dir.path().canonicalize().unwrap().join("PrivateFile");
    assert_eq!(entry(&p).unwrap(), expected);
    let alias = dir.path().join("privatefile");
    if alias.exists() {
        assert_eq!(entry(&alias).unwrap(), expected);
    }
}

#[cfg(unix)]
#[test]
fn publication_operates_on_link_entries_not_destinations() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("entry");
    let source = dir.path().join("source");
    fs::write(&source, b"data").unwrap();
    publish_link(Path::new("source"), &p, false).unwrap();
    assert!(publish_private(&p, b"replacement", true).is_err());
    publish_link(Path::new("missing"), &p, true).unwrap();
    assert_eq!(
        entry(&p).unwrap(),
        dir.path().canonicalize().unwrap().join("entry")
    );
    assert_eq!(fs::read_link(&p).unwrap(), Path::new("missing"));
    assert!(publish_materialized(&p, Path::new("source"), b"wrong", PublishMode::Private).is_err());
    assert_eq!(fs::read_link(&p).unwrap(), Path::new("missing"));
    publish_materialized(&p, Path::new("missing"), b"ready", PublishMode::Private).unwrap();
    assert!(fs::symlink_metadata(&p).unwrap().is_file());
    assert_eq!(fs::read(&p).unwrap(), b"ready");
    assert!(publish_checked(&p, b"wrong", PublishMode::Private, b"stale").is_err());
    assert_eq!(fs::read(&p).unwrap(), b"ready");
    assert_eq!(fs::read(source).unwrap(), b"data");
}

#[cfg(unix)]
#[test]
fn default_publish_respects_umask_instead_of_forcing_private_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let regular = dir.path().join("regular");
    let baseline = dir.path().join("baseline");
    fs::write(&baseline, b"ok").unwrap();
    publish(&regular, b"hello", false, PublishMode::Default).unwrap();
    assert_eq!(
        fs::metadata(&regular).unwrap().permissions().mode() & 0o777,
        fs::metadata(&baseline).unwrap().permissions().mode() & 0o777
    );
}
