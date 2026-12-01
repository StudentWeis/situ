#![cfg(unix)]
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};
struct Demo {
    _dir: tempfile::TempDir,
    repo: PathBuf,
    home: PathBuf,
    state: PathBuf,
}
impl Demo {
    fn new(resource: &str) -> Self {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().canonicalize().unwrap();
        let repo = p.join("repo");
        let home = p.join("home");
        fs::create_dir_all(repo.join("demo")).unwrap();
        fs::create_dir(&home).unwrap();
        fs::write(
            repo.join("situ.toml"),
            "repo_id='test'\n[units]\ndemo='demo'\n",
        )
        .unwrap();
        fs::write(repo.join("demo/unit.toml"),format!("[unit]\nname='demo'\n[[resources]]\ntype='file'\nsource='desired'\ntarget='${{home}}/prefs'\n{resource}\n")).unwrap();
        fs::write(repo.join("demo/desired"), "repo\n").unwrap();
        Self {
            _dir: t,
            repo,
            home,
            state: p.join("state"),
        }
    }
    fn run(&self, cmd: &[&str], status: i32) -> Value {
        let o = Command::new(env!("CARGO_BIN_EXE_situ"))
            .arg("--repo")
            .arg(&self.repo)
            .arg("--home")
            .arg(&self.home)
            .arg("--state-dir")
            .arg(&self.state)
            .arg("--json")
            .args(cmd)
            .output()
            .unwrap();
        assert_eq!(
            o.status.code(),
            Some(status),
            "{} {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).unwrap()
    }
}
#[test]
fn migration_cannot_clobber_a_different_base() {
    let d = Demo::new("");
    let target = d.home.join("prefs");
    fs::write(&target, "old\n").unwrap();
    let src = d.state.with_file_name("legacy.json");
    let hash = blake3::hash(b"old\n").to_hex().to_string();
    let legacy = json!({target.display().to_string():{"file":{"unit":"demo","repo":"test","hash":format!("{hash}:None")}}});
    fs::write(&src, legacy.to_string()).unwrap();
    let file = src.to_str().unwrap();
    d.run(&["migrate-doter", "demo", "--from", file, "--preview"], 0);
    assert!(!d.state.exists());
    d.run(&["migrate-doter", "demo", "--from", file], 0);
    assert_eq!(fs::read_to_string(&target).unwrap(), "old\n");
    d.run(&["apply"], 0);
    assert_eq!(fs::read_to_string(&target).unwrap(), "repo\n");
    let ledger = d.state.join("situ/repos/test.json");
    let before = fs::read(&ledger).unwrap();
    d.run(&["migrate-doter", "demo", "--from", file], 3);
    assert_eq!(before, fs::read(&ledger).unwrap());
    assert_eq!(fs::read_to_string(src).unwrap(), legacy.to_string());
}
#[test]
fn backups_from_one_apply_share_a_run_and_keep_only_the_old_bytes() {
    let d = Demo::new("backup=true");
    let manifest = d.repo.join("demo/unit.toml");
    let mut unit = fs::read_to_string(&manifest).unwrap();
    unit.push_str(
        "\n[[resources]]\ntype='file'\nsource='desired'\ntarget='${home}/other'\nbackup=true\n",
    );
    fs::write(manifest, unit).unwrap();
    d.run(&["apply"], 0);
    fs::write(d.repo.join("demo/desired"), "changed").unwrap();
    let out = d.run(&["apply"], 0);
    let backups: Vec<PathBuf> = serde_json::from_value(out["backups"].clone()).unwrap();
    assert_eq!(backups.len(), 2);
    assert_ne!(backups[0], backups[1]);
    assert_eq!(backups[0].parent(), backups[1].parent());
    for p in backups {
        assert_eq!(fs::read(&p).unwrap(), b"repo\n");
        assert_eq!(
            fs::metadata(p).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
}
#[test]
fn explicit_adoption_and_private_mode_do_not_backup_contents() {
    let d = Demo::new("private=true\nbackup=true");
    let p = d.home.join("prefs");
    fs::write(&p, "local").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    d.run(&["adopt", "demo", "--from-local"], 0);
    assert_eq!(fs::read_to_string(&p).unwrap(), "local");
    d.run(&["apply"], 0);
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!d.state.join("situ/backups").exists());
    assert_eq!(fs::read_to_string(p).unwrap(), "repo\n");
}
#[test]
fn private_reconciliation_checks_special_bits_and_rejects_public_ledger() {
    let d = Demo::new("private=true");
    d.run(&["apply"], 0);
    let p = d.home.join("prefs");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o4600)).unwrap();
    d.run(&["apply"], 0);
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let ledger = d.state.join("situ/repos/test.json");
    let before = fs::read(&ledger).unwrap();
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(d.run(&["plan"], 3)["code"], "E_LEDGER_PERMISSIONS");
    assert_eq!(before, fs::read(&ledger).unwrap());
    assert_eq!(
        fs::metadata(&ledger).unwrap().permissions().mode() & 0o7777,
        0o644
    );
}
#[test]
fn static_validation_rejects_literal_link_before_source_lookup() {
    let d = Demo::new("");
    fs::write(d.repo.join("demo/unit.toml"),"[unit]\nname='demo'\n[[resources]]\ntype='link'\ncontent='not a path'\ntarget='${home}/prefs'").unwrap();
    d.run(&["validate"], 3);
    assert!(!d.state.exists());
}
#[test]
fn temp_feature_evaluation_does_not_enable_future_cleanup() {
    let d = Demo::new("when={feature='addon'}\non_remove='prune'");
    fs::write(d.repo.join("situ.toml"),"repo_id='test'\n[features]\noptional=['addon']\n[profiles.dev]\nfeatures=['addon']\n[units]\ndemo='demo'\n").unwrap();
    d.run(&["apply", "--profile", "dev"], 0);
    assert!(d.home.join("prefs").exists());
    let ledger: Value =
        serde_json::from_slice(&fs::read(d.state.join("situ/repos/test.json")).unwrap()).unwrap();
    assert_eq!(ledger["enabled_features"], json!([]));
}
