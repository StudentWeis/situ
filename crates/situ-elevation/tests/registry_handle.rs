#![cfg(windows)]
use situ_elevation::registry::{CheckedBatch, DwordEdit, Outcome};
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, REG_CREATED_NEW_KEY},
};

#[test]
#[ignore = "run explicitly in a disposable Windows guest"]
fn scoped_handle_validates_preimage_and_preserves_other_values() -> std::io::Result<()> {
    assert_eq!(
        std::env::var("SITU_DISPOSABLE_REGISTRY_TEST").as_deref(),
        Ok("1")
    );
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
    let name = format!("Software\\SituAcceptance-{}", blake3::hash(&nonce).to_hex());
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let (key, disposition) = root.create_subkey(&name)?;
    assert_eq!(disposition, REG_CREATED_NEW_KEY);
    let result = (|| -> std::io::Result<()> {
        key.set_value("other", &42_u32)?;
        assert_eq!(
            DwordEdit::new("mine", None, Some(7))?.dispatch(&key),
            Outcome::Verified
        );
        assert_eq!(
            DwordEdit::new("mine", Some(6), None)?.dispatch(&key),
            Outcome::NotCommitted
        );
        assert_eq!(key.get_value::<u32, _>("mine")?, 7);
        assert_eq!(
            DwordEdit::new("mine", Some(7), None)?.dispatch(&key),
            Outcome::Verified
        );
        key.set_value("mine", &"external")?;
        assert_eq!(
            DwordEdit::new("mine", None, Some(8))?.dispatch(&key),
            Outcome::NotCommitted
        );
        assert_eq!(key.get_value::<String, _>("mine")?, "external");
        assert_eq!(key.get_value::<u32, _>("other")?, 42);
        assert!(DwordEdit::new("elsewhere\\mine", None, None).is_err());
        let put = |name, n| DwordEdit::new(name, None, Some(n));
        assert!(CheckedBatch::prepare(&key, vec![put("First", 1)?, put("FIRST", 2)?]).is_err());
        // A bad final preimage cannot allow an earlier value to change.
        assert!(CheckedBatch::prepare(&key, vec![put("first", 1)?, put("other", 2)?]).is_err());
        assert_eq!(
            key.get_raw_value("first").unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        let mut batch = CheckedBatch::prepare(
            &key,
            vec![put("first", 1)?, put("second", 2)?, put("tail", 3)?],
        )?;
        assert_eq!(batch.dispatch_next(), Some(Outcome::Verified));
        key.set_value("second", &777_u32)?;
        assert_eq!(batch.dispatch_next(), Some(Outcome::NotCommitted));
        assert_eq!(batch.dispatch_next(), None);
        assert_eq!(key.get_value::<u32, _>("first")?, 1);
        assert_eq!(key.get_value::<u32, _>("second")?, 777);
        assert_eq!(
            key.get_raw_value("tail").unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        Ok(())
    })();
    drop(key);
    root.delete_subkey(&name)?;
    result
}
