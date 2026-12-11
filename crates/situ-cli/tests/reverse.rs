use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};

struct Site {
    _temp: tempfile::TempDir,
    repo: PathBuf,
    home: PathBuf,
    state: PathBuf,
}
impl Site {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let s = Self {
            repo: root.join("repo"),
            home: root.join("home"),
            state: root.join("state"),
            _temp: temp,
        };
        for u in ["a", "b"] {
            fs::create_dir_all(s.repo.join(u)).unwrap();
            fs::write(s.repo.join(u).join("src"), u).unwrap();
            s.unit(u, "src", "");
        }
        fs::create_dir(&s.home).unwrap();
        fs::write(
            s.repo.join("situ.toml"),
            "repo_id='demo'\n[units]\na='a'\nb='b'\n",
        )
        .unwrap();
        s
    }
    fn unit(&self, u: &str, src: &str, extra: &str) {
        fs::write(self.repo.join(u).join("unit.toml"),format!("[unit]\nname='{u}'\n[[resources]]\ntype='file'\ndirection='two_way'\nsource='{src}'\ntarget='${{home}}/{u}'\n{extra}")).unwrap();
    }
    fn run(&self, args: &[&str], expected: i32) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_situ"))
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .arg("--repo")
            .arg(&self.repo)
            .arg("--home")
            .arg(&self.home)
            .arg("--state-dir")
            .arg(&self.state)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{args:?}: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn ledger(&self) -> Vec<u8> {
        fs::read(self.state.join("situ/repos/demo.json")).unwrap()
    }
}

#[test]
fn combined_approval_binds_new_fragment_drift_before_any_source_or_baseline_changes() {
    let s = Site::new();
    s.unit("a","src","[[resources]]\ntype='patch'\nformat='toml'\ndirection='two_way'\ntarget='${home}/config'\nlock_strategy={file='${home}/app.lock'}\n[resources.set]\nzoom = 1 # keep comment\n");
    fs::write(s.home.join("app.lock"), "").unwrap();
    s.run(&["apply"], 0);
    fs::write(s.home.join("a"), "changed file").unwrap();
    let preview = s.run(&["pull-diff", "--only-drift"], 0);
    fs::write(s.home.join("config"), "zoom=2\n").unwrap();
    let before = s.ledger();
    s.run(
        &[
            "pull",
            "--only-drift",
            "--expect-plan",
            preview["plan_digest"].as_str().unwrap(),
        ],
        3,
    );
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(s.ledger(), before);
    let preview = s.run(&["pull-diff", "--only-drift"], 0);
    s.run(
        &[
            "pull",
            "--only-drift",
            "--expect-plan",
            preview["plan_digest"].as_str().unwrap(),
        ],
        0,
    );
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"changed file");
    assert!(
        fs::read_to_string(s.repo.join("a/unit.toml"))
            .unwrap()
            .contains("zoom = 2 # keep comment")
    );
    s.run(&["status"], 0);
}

#[test]
fn only_drift_never_imports_an_unbaselined_file_even_with_a_local_preference() {
    let s = Site::new();
    fs::write(s.home.join("a"), "unowned").unwrap();
    s.run(&["pull", "a", "--only-drift", "--prefer-local"], 3);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert!(!s.state.join("situ/repos/demo.json").exists());
    s.run(&["pull", "a", "--prefer-local"], 0);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"unowned");
    s.run(&["status", "a"], 0);
}

#[test]
fn source_consumed_by_unselected_unit_is_not_reversible() {
    let s = Site::new();
    s.unit("b", "../a/src", "");
    s.run(&["apply", "a"], 0);
    fs::write(s.home.join("a"), "changed").unwrap();
    let before = s.ledger();
    s.run(&["pull", "a"], 3);
    assert!(!s.home.join("b").exists());
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(s.ledger(), before);
}

#[test]
fn pull_refuses_an_untracked_hardlink_to_the_repository_source() {
    let s = Site::new();
    s.run(&["apply", "a"], 0);
    let before = s.ledger();
    fs::hard_link(s.repo.join("a/src"), s.home.join("unmanaged")).unwrap();
    fs::write(s.home.join("a"), "new").unwrap();
    s.run(&["pull", "a"], 3);
    assert_eq!(s.ledger(), before);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(fs::read(s.home.join("unmanaged")).unwrap(), b"a");
}

#[test]
fn effective_gitdir_blocks_pull_and_sync_then_sync_applies_only_repo_changes() {
    let s = Site::new();
    s.run(&["apply"], 0);
    let before = s.ledger();
    fs::write(s.home.join("a"), "reverse").unwrap();
    fs::write(s.repo.join("b/src"), "forward").unwrap();
    let git = s.repo.with_file_name("gitdir");
    fs::create_dir_all(git.join("rebase-merge")).unwrap();
    fs::write(s.repo.join(".git"), "gitdir: ../gitdir\n").unwrap();
    for cmd in ["pull", "sync"] {
        assert_eq!(s.run(&[cmd], 3)["code"], "E_GIT_BUSY");
    }
    assert_eq!(s.ledger(), before);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"b");
    fs::remove_dir(git.join("rebase-merge")).unwrap();
    s.run(&["sync"], 0);
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"forward");
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"reverse");
    s.run(&["status"], 0);
}

#[test]
fn sync_preflights_the_down_phase_before_writing_a_reversible_source() {
    let s = Site::new();
    let b = s.repo.join("b/unit.toml");
    fs::write(
        &b,
        fs::read_to_string(&b)
            .unwrap()
            .replace("two_way", "one_way"),
    )
    .unwrap();
    s.run(&["apply"], 0);
    let before = s.ledger();
    fs::write(s.home.join("a"), "up").unwrap();
    fs::write(s.home.join("b"), "local").unwrap();
    fs::write(s.repo.join("b/src"), "repo").unwrap();
    s.run(&["sync"], 3);
    assert_eq!(s.ledger(), before);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"local");
    s.run(&["sync", "a"], 0);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"up");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"local");
}

#[test]
fn lossy_eol_or_missing_local_blocks_other_reversible_jobs() {
    let s = Site::new();
    s.unit("b", "src", "eol='lf'\n");
    fs::write(s.repo.join("b/src"), b"b\r\n").unwrap();
    s.run(&["apply"], 0);
    let before = s.ledger();
    fs::write(s.home.join("a"), "preserve").unwrap();
    fs::write(s.home.join("b"), "new\n").unwrap();
    s.run(&["pull"], 3);
    fs::remove_file(s.home.join("b")).unwrap();
    s.run(&["pull"], 3);
    assert_eq!(fs::read(s.repo.join("b/src")).unwrap(), b"b\r\n");
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(s.ledger(), before);
}

#[test]
fn sync_plan_binds_both_directions_with_expect_plan_and_diffs() {
    let s = Site::new();
    s.run(&["apply"], 0);
    let before = s.ledger();
    fs::write(s.home.join("a"), "from-local\n").unwrap();
    fs::write(s.repo.join("b/src"), "from-repo\n").unwrap();

    let preview = s.run(&["sync", "--plan", "--diff"], 0);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"b");
    assert_eq!(s.ledger(), before);
    let items = preview["items"].as_array().unwrap();
    assert!(!items.iter().any(|i| i["status"] == "blocked"));
    assert!(items.iter().any(|i| i["status"] == "pull"));
    assert!(items.iter().any(|i| i["status"] == "publish"));
    assert_eq!(preview["diffs"].as_array().unwrap().len(), 2);
    let digest = preview["plan_digest"].as_str().unwrap().to_owned();
    let next = preview["resolutions"][0]["argv"].as_array().unwrap();
    assert!(next.iter().any(|v| v == "sync") && next.iter().any(|v| v == &digest));

    fs::write(s.home.join("a"), "changed-again\n").unwrap();
    let stale = s.run(&["sync", "--expect-plan", &digest], 3);
    assert_eq!(stale["code"], "E_PLAN_CHANGED");
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"a");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"b");

    let fresh = s.run(&["sync", "--plan"], 0);
    let fresh_digest = fresh["plan_digest"].as_str().unwrap();
    s.run(&["sync", "--expect-plan", fresh_digest], 0);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"changed-again\n");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"from-repo\n");
    s.run(&["status"], 0);

    fs::write(s.home.join("a"), "local-conflict\n").unwrap();
    fs::write(s.repo.join("a/src"), "repo-conflict\n").unwrap();
    s.run(&["sync", "--plan"], 3);
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"repo-conflict\n");
}

#[test]
fn watch_pull_drift_pulls_only_baselined_local_drift_and_rejects_prefer_local() {
    let s = Site::new();
    s.run(&["apply"], 0);

    let rejected = Command::new(env!("CARGO_BIN_EXE_situ"))
        .arg("--repo")
        .arg(&s.repo)
        .arg("--home")
        .arg(&s.home)
        .arg("--state-dir")
        .arg(&s.state)
        .args(["watch", "--pull-drift", "--prefer-local", "--once", "a"])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(1));

    fs::write(s.home.join("a"), "watched-edit\n").unwrap();
    let pulled = s.run(
        &["watch", "--pull-drift", "--once", "--json-events", "a"],
        0,
    );
    assert_eq!(pulled["event"], "watch_pulled");
    assert_eq!(fs::read(s.repo.join("a/src")).unwrap(), b"watched-edit\n");
    s.run(&["status", "a"], 0);

    fs::write(s.home.join("b"), "local-b\n").unwrap();
    fs::write(s.repo.join("b/src"), "repo-b\n").unwrap();
    let blocked = s.run(
        &["watch", "--pull-drift", "--once", "--json-events", "b"],
        3,
    );
    assert_eq!(blocked["event"], "watch_blocked");
    assert_eq!(fs::read(s.repo.join("b/src")).unwrap(), b"repo-b\n");
    assert_eq!(fs::read(s.home.join("b")).unwrap(), b"local-b\n");
}
