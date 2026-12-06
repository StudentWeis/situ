use anyhow::Result;
use situ_pack::{Cache, Lockfile, Spec};
use std::{fs, io::Write};
const V1: &str = "d04c13c4d00947807bebb032cb2dade8c8897044";
const V2: &str = "7c36faeb61fee68dc7db7b2f5985b0e399d65493";

#[cfg(unix)]
#[test]
fn isolated_cache_does_not_place_packages_in_redirected_data_directory() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("home");
    let shared = tmp.path().join("shared");
    fs::create_dir(&home)?;
    fs::create_dir(&shared)?;
    std::os::unix::fs::symlink(&shared, home.join(".local"))?;
    let cache = Cache::isolated(&home.join(".local/share"), &home)?;
    assert!(cache.sync(&home, &[]).is_err());
    assert!(!shared.join("share").exists());
    assert!(!home.join("situ-lock.json").exists());
    Ok(())
}

#[test]
fn update_never_overwrites_another_repositories_pin() -> Result<()> {
    // Import a fixed two-version object pack; no checkout, hooks, Git commands or network.
    let tmp = tempfile::tempdir()?;
    let upstream = tmp.path().join("upstream.git");
    let git = git2::Repository::init_bare(&upstream)?;
    let bytes = include_str!("fixtures/versions.pack.hex")
        .trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let odb = git.odb()?;
    let mut pack = odb.packwriter()?;
    pack.write_all(&bytes)?;
    pack.commit()?;
    let set_version = |id| {
        git.reference(
            "refs/heads/stable",
            git2::Oid::from_str(id)?,
            true,
            "fixture",
        )
        .map(drop)
    };
    set_version(V1)?;
    let specs = [Spec {
        src: upstream.to_str().unwrap().into(),
        version: "stable".into(),
    }];
    let cache = Cache::new(&tmp.path().join("data"));
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    fs::create_dir(&a)?;
    fs::create_dir(&b)?;
    let first = cache.sync(&a, &specs)?;
    assert_eq!(first.plugins[0].rev, V1);
    assert_eq!(first, cache.sync(&b, &specs)?);
    set_version(V2)?;
    assert_eq!(first, cache.sync(&a, &specs)?);
    let next = cache.update(&a, &specs)?;
    assert_eq!(next.plugins[0].rev, V2);
    assert_eq!(
        cache.snapshot(&first.plugins[0])?.get("lua/demo/init.lua"),
        Some(b"return {version=1}\n".as_slice())
    );
    assert!(cache.clean(&[])?.is_empty());
    cache.update(&b, &specs)?;
    assert_eq!(cache.clean(&[])?.len(), 1);
    assert!(cache.snapshot(&first.plugins[0]).is_err());
    assert_eq!(Lockfile::read(&a)?, next);
    let pin = &next.plugins[0];
    let modified = tmp
        .path()
        .join("data/situ/plugins")
        .join(blake3::hash(pin.src.as_bytes()).to_hex().as_str())
        .join(format!("{}-{}", pin.rev, pin.tree_hash))
        .join("lua/demo/init.lua");
    fs::write(modified, b"return {}")?;
    assert!(cache.snapshot(pin).is_err());
    assert!(cache.sync(&b, &specs).is_err());
    Ok(())
}

#[test]
fn lock_validation_tracks_version_ignores_order_and_clean_prunes_missing_repos() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let upstream = tmp.path().join("upstream.git");
    let git = git2::Repository::init_bare(&upstream)?;
    let bytes = include_str!("fixtures/versions.pack.hex")
        .trim()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let odb = git.odb()?;
    let mut pack = odb.packwriter()?;
    pack.write_all(&bytes)?;
    pack.commit()?;

    let cache = Cache::new(&tmp.path().join("data"));
    let repo_a = tmp.path().join("a");
    let repo_b = tmp.path().join("b");
    fs::create_dir(&repo_a)?;
    fs::create_dir(&repo_b)?;

    // Direct 40-char commit SHA pinning works without refs.
    let spec_v1 = [Spec {
        src: upstream.to_str().unwrap().into(),
        version: V1.into(),
    }];
    let spec_v2 = [Spec {
        src: upstream.to_str().unwrap().into(),
        version: V2.into(),
    }];
    let lock_a = cache.sync(&repo_a, &spec_v1)?;
    assert_eq!(lock_a.plugins[0].rev, V1);
    assert_eq!(lock_a.plugins[0].version.as_deref(), Some(V1));
    // Changing spec.version must be detected by sync validation.
    assert!(cache.sync(&repo_a, &spec_v2).is_err());

    cache.sync(&repo_b, &spec_v2)?;
    // Delete repo_a on disk: strict clean blocks, prune_missing recovers and cleans V1.
    fs::remove_dir_all(&repo_a)?;
    assert!(cache.clean(&[]).is_err());
    let removed = cache.clean_with_options(&[], true)?;
    assert_eq!(removed.len(), 1);
    assert!(cache.snapshot(&lock_a.plugins[0]).is_err());

    // Order-independent Lockfile::validate check.
    let multi = Lockfile {
        plugins: vec![
            situ_pack::Locked {
                src: "https://example.com/a.git".into(),
                version: Some("v1".into()),
                rev: V1.into(),
                tree_hash: "0".repeat(64),
            },
            situ_pack::Locked {
                src: "https://example.com/b.git".into(),
                version: Some("v2".into()),
                rev: V2.into(),
                tree_hash: "1".repeat(64),
            },
        ],
    };
    let reversed = [
        Spec {
            src: "https://example.com/b.git".into(),
            version: "v2".into(),
        },
        Spec {
            src: "https://example.com/a.git".into(),
            version: "v1".into(),
        },
    ];
    multi.validate(&reversed)?;
    Ok(())
}
