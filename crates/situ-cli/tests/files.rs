#![cfg(unix)]
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};
struct Site {
    _temp: tempfile::TempDir,
    repo: PathBuf,
    home: PathBuf,
    state: PathBuf,
}
impl Site {
    fn new() -> Self {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let repo = root.join("repo");
        let home = root.join("home");
        fs::create_dir_all(repo.join("u")).unwrap();
        fs::create_dir(&home).unwrap();
        fs::write(repo.join("situ.toml"), "repo_id='demo'\n[units]\nu='u'\n").unwrap();
        fs::write(repo.join("u/src"), "initial\n").unwrap();
        let s = Self {
            _temp: t,
            repo,
            home,
            state: root.join("state"),
        };
        s.resources("file", "${home}/config");
        s
    }
    fn resources(&self, kind: &str, target: &str) {
        fs::write(
            self.repo.join("u/unit.toml"),
            format!(
                "[unit]\nname='u'\n[[resources]]\ntype='{kind}'\nsource='src'\ntarget='{target}'\n"
            ),
        )
        .unwrap();
    }
    fn run(&self, repo: &Path, args: &[&str], code: i32) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_situ"))
            .arg("--repo")
            .arg(repo)
            .arg("--home")
            .arg(&self.home)
            .arg("--state-dir")
            .arg(&self.state)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}
#[test]
fn apply_binds_plan_and_does_not_rewrite_converged_files() {
    let s = Site::new();
    let plan = s.run(&s.repo, &["plan"], 0);
    assert!(!s.state.exists());
    fs::write(s.repo.join("u/src"), "changed\n").unwrap();
    s.run(
        &s.repo,
        &[
            "apply",
            "--expect-plan",
            plan["plan_digest"].as_str().unwrap(),
        ],
        3,
    );
    let p = s.home.join("config");
    assert!(!p.exists());
    s.run(&s.repo, &["apply"], 0);
    assert_eq!(fs::read(&p).unwrap(), b"changed\n");
    let inode = p.metadata().unwrap().ino();
    s.run(&s.repo, &["apply"], 0);
    assert_eq!(inode, p.metadata().unwrap().ino());
    let ledger = s.state.join("situ/repos/demo.json");
    assert_eq!(
        ledger.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let before = fs::read(&ledger).unwrap();
    fs::write(&p, "mine").unwrap();
    s.run(&s.repo, &["apply"], 3);
    assert_eq!(fs::read(&p).unwrap(), b"mine");
    assert_eq!(before, fs::read(&ledger).unwrap())
}
#[test]
fn another_writer_cannot_take_existing_claim() {
    let s = Site::new();
    s.run(&s.repo, &["apply"], 0);
    let other = s.repo.with_file_name("other");
    fs::create_dir_all(other.join("u")).unwrap();
    for f in ["situ.toml", "u/unit.toml", "u/src"] {
        fs::copy(s.repo.join(f), other.join(f)).unwrap();
    }
    assert_eq!(s.run(&other, &["apply"], 3)["code"], "E_WORKTREE_MISMATCH");
    fs::write(other.join("situ.toml"), "repo_id='other'\n[units]\nu='u'\n").unwrap();
    assert_eq!(s.run(&other, &["apply"], 3)["code"], "E_OWNER_CONFLICT");
}
#[test]
fn isolation_follows_parents_not_leaf_links() {
    let s = Site::new();
    symlink(&s.repo, s.home.join("escape")).unwrap();
    s.resources("file", "${home}/escape/out");
    assert_eq!(
        s.run(&s.repo, &["apply"], 3)["code"],
        "E_ISOLATED_WRITE_ESCAPE"
    );
    assert!(!s.repo.join("out").exists());
    s.resources("link", "${home}/config");
    s.run(&s.repo, &["apply"], 0);
    assert_eq!(
        fs::read_link(s.home.join("config")).unwrap(),
        s.repo.join("u/src")
    );
    s.run(&s.repo, &["status"], 0);
}
#[test]
fn recursive_glob_prunes_only_unchanged_links() {
    let s = Site::new();
    let sub = s.repo.join("u/srcdir/sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("one.ini"), "1").unwrap();
    fs::write(sub.join("two.ini"), "2").unwrap();
    fs::write(s.repo.join("u/unit.toml"),"[unit]\nname='u'\n[[resources]]\ntype='link'\nsource_glob='srcdir/**/*.ini'\ntarget_dir='${home}/links'\non_remove='prune'\n").unwrap();
    s.run(&s.repo, &["apply"], 0);
    let link = s.home.join("links/sub/one.ini");
    assert_eq!(fs::read_link(&link).unwrap(), sub.join("one.ini"));
    fs::remove_file(sub.join("one.ini")).unwrap();
    s.run(&s.repo, &["apply"], 0);
    assert!(fs::symlink_metadata(link).is_err());
    assert!(s.home.join("links/sub/two.ini").is_symlink());
}
#[test]
fn shallow_source_glob_skips_unreadable_nested_directories() {
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let s = Site::new();
    let srcdir = s.repo.join("u/srcdir");
    let blocked = srcdir.join("blocked");
    fs::create_dir_all(&blocked).unwrap();
    fs::write(srcdir.join("top.ini"), "top").unwrap();
    fs::write(blocked.join("deep.ini"), "deep").unwrap();
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
    let _guard = RestoreMode(blocked);

    fs::write(
        s.repo.join("u/unit.toml"),
        "[unit]\nname='u'\n[[resources]]\ntype='link'\nsource_glob='srcdir/*.ini'\ntarget_dir='${home}/links'\non_remove='prune'\n",
    )
    .unwrap();
    s.run(&s.repo, &["apply"], 0);
    assert_eq!(
        fs::read_link(s.home.join("links/top.ini")).unwrap(),
        srcdir.join("top.ini")
    );
    assert!(!s.home.join("links/blocked").exists());
}
#[test]
fn disabling_feature_prunes_only_its_resource() {
    let s = Site::new();
    fs::write(
        s.repo.join("situ.toml"),
        "repo_id='demo'\n[features]\nrequired=['base']\noptional=['extra']\n[units]\nu='u'\n",
    )
    .unwrap();
    fs::write(s.repo.join("u/unit.toml"),"[unit]\nname='u'\n[[resources]]\ntype='file'\nsource='src'\ntarget='${home}/main'\n[[resources]]\ntype='link'\nsource='src'\ntarget='${home}/optional'\nwhen={feature='extra'}\non_remove='prune'\n").unwrap();
    s.run(&s.repo, &["feature", "enable", "extra"], 0);
    s.run(&s.repo, &["apply"], 0);
    assert!(s.home.join("optional").is_symlink());
    s.run(&s.repo, &["feature", "disable", "base"], 3);
    s.run(&s.repo, &["feature", "disable", "extra"], 0);
    s.run(&s.repo, &["apply"], 0);
    assert!(!s.home.join("optional").is_symlink());
    assert_eq!(fs::read(s.home.join("main")).unwrap(), b"initial\n");
}
#[test]
fn shared_jsonc_binds_managed_atoms_not_application_state() {
    let s = Site::new();
    fs::write(s.home.join("app.lock"), "").unwrap();
    let p = s.home.join("settings.jsonc");
    fs::write(&p, "{\n // ui comment\n \"recent\": 1,\n}\n").unwrap();
    let res = "[[resources]]\ntype='patch'\nformat='jsonc'\ntarget='${home}/settings.jsonc'\nlock_strategy={file='${home}/app.lock'}\non_remove='prune'\n";
    let first = format!("[unit]\nname='u'\n{res}[resources.set]\nlang='en'\n");
    let file = s.repo.join("u/unit.toml");
    fs::write(
        &file,
        format!("{first}{res}[resources.set]\nfont.size=12\n"),
    )
    .unwrap();
    let plan = s.run(&s.repo, &["plan"], 0);
    fs::write(&p, "{\n // ui comment\n \"recent\": 84,\n}\n").unwrap();
    let f = fs::File::open(s.home.join("app.lock")).unwrap();
    f.try_lock().unwrap();
    assert_eq!(s.run(&s.repo, &["apply"], 3)["code"], "E_SHARED_LOCK_BUSY");
    assert!(!s.state.join("situ/repos/demo.json").exists());
    drop(f);
    s.run(
        &s.repo,
        &[
            "apply",
            "--expect-plan",
            plan["plan_digest"].as_str().unwrap(),
        ],
        0,
    );
    let text = fs::read_to_string(&p).unwrap();
    for needle in ["// ui comment", "\"recent\": 84", "\"lang\"", "\"size\""] {
        assert!(text.contains(needle), "{text}")
    }
    fs::write(&file, first).unwrap();
    s.run(&s.repo, &["apply"], 0);
    let text = fs::read_to_string(&p).unwrap();
    assert!(!text.contains("size"));
    assert!(text.contains("\"recent\": 84"));
    fs::write(&p, text.replace("\"en\"", "\"fr\"")).unwrap();
    s.run(&s.repo, &["apply"], 3);
    assert!(fs::read_to_string(p).unwrap().contains("\"fr\""));
}
#[test]
fn block_preserves_bom_eol_and_prunes_only_its_lines() {
    let s = Site::new();
    let p = s.home.join("rc");
    fs::write(&p, "\u{feff}mine\r\n").unwrap();
    let unit = s.repo.join("u/unit.toml");
    let block = "[unit]\nname='u'\n[[resources]]\ntype='block'\ntarget='${home}/rc'\nmarker='aliases'\nsource='src'\non_remove='prune'\n";
    // Explicit lock_strategy still enforces the lock file when declared.
    fs::write(
        &unit,
        format!("{block}lock_strategy={{file='${{home}}/missing.lock'}}\n"),
    )
    .unwrap();
    assert_eq!(
        s.run(&s.repo, &["apply"], 3)["code"],
        "E_SHARED_LOCK_REQUIRED"
    );
    // Omitting lock_strategy falls back to atomic replacement and identity checks.
    fs::write(&unit, block).unwrap();
    s.run(&s.repo, &["apply"], 0);
    assert_eq!(
        fs::read_to_string(&p).unwrap(),
        "\u{feff}mine\r\n# >>> aliases\r\ninitial\r\n# <<< aliases\r\n"
    );
    fs::write(&unit, "[unit]\nname='u'\n").unwrap();
    s.run(&s.repo, &["apply"], 0);
    assert_eq!(fs::read_to_string(&p).unwrap(), "\u{feff}mine\r\n");
}
#[test]
fn nonexistent_home_supports_read_only_plan_and_status_without_creating_home() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let repo = root.join("repo");
    let home = root.join("missing home");
    let state = home.join(".local/state");
    fs::create_dir_all(repo.join("u")).unwrap();
    fs::write(repo.join("u/src"), "hello\n").unwrap();
    fs::write(repo.join("situ.toml"), "repo_id='demo'\n[units]\nu='u'\n").unwrap();
    fs::write(
        repo.join("u/unit.toml"),
        "[unit]\nname='u'\n[[resources]]\ntype='link'\nsource='src'\ntarget='${xdg_config}/u/src'\n",
    )
    .unwrap();
    let run = |args: &[&str], expected: i32| {
        let out = Command::new(env!("CARGO_BIN_EXE_situ"))
            .arg("--repo")
            .arg(&repo)
            .arg("--home")
            .arg(&home)
            .arg("--state-dir")
            .arg(&state)
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let plan = run(&["plan"], 0);
    assert!(!home.exists());
    assert_eq!(plan["items"][0]["status"], "publish");
    run(&["status"], 2);
    assert!(!home.exists());
    run(&["apply"], 0);
    assert!(home.join(".config/u/src").is_symlink());
    run(&["status"], 0);
}
#[test]
fn pull_binds_all_drift_and_respects_linked_gitdir() {
    let s = Site::new();
    let unit = s.repo.join("u/unit.toml");
    let before = "[unit]\nname='u'\n[[resources]]\ntype='patch'\ndirection='two_way'\ntarget='${home}/settings.toml'\nlock_strategy={file='${home}/app.lock'}\nformat='toml'\n[resources.set]\nzoom = 12 # preferred\nwidth = 400\n";
    fs::write(&unit, before).unwrap();
    fs::write(s.home.join("app.lock"), "").unwrap();
    s.run(&s.repo, &["apply"], 0);
    let ledger = s.state.join("situ/repos/demo.json");
    let saved = fs::read(&ledger).unwrap();
    let p = s.home.join("settings.toml");
    fs::write(&p, "zoom=16\nwidth=400\nother='unmanaged'\n").unwrap();
    let preview = s.run(&s.repo, &["watch", "u", "--once", "--json-events"], 0);
    assert!(
        preview["suggested_argv"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "--expect-plan")
    );
    assert_eq!(fs::read(&ledger).unwrap(), saved);
    fs::write(&p, "zoom=16\nwidth=500\nother='unmanaged'\n").unwrap();
    assert_eq!(
        s.run(
            &s.repo,
            &[
                "pull",
                "u",
                "--only-drift",
                "--expect-plan",
                preview["plan_digest"].as_str().unwrap()
            ],
            3
        )["code"],
        "E_PLAN_CHANGED"
    );
    let gd = s.repo.with_file_name("worktree-gitdir");
    fs::create_dir_all(gd.join("rebase-merge")).unwrap();
    fs::write(s.repo.join(".git"), "gitdir: ../worktree-gitdir\n").unwrap();
    assert_eq!(
        s.run(&s.repo, &["pull", "u", "--only-drift"], 3)["code"],
        "E_GIT_BUSY"
    );
    assert_eq!(fs::read_to_string(&unit).unwrap(), before);
    assert_eq!(fs::read(&ledger).unwrap(), saved);
    fs::remove_dir(gd.join("rebase-merge")).unwrap();
    s.run(&s.repo, &["pull", "u", "--only-drift"], 0);
    let after = fs::read_to_string(unit).unwrap();
    assert!(after.contains("zoom = 16 # preferred"));
    assert!(after.contains("width = 500"));
    assert!(!after.contains("unmanaged"));
    s.run(&s.repo, &["status"], 0);
}
#[test]
fn update_does_not_break_hardlinks() {
    let s = Site::new();
    s.run(&s.repo, &["apply"], 0);
    fs::hard_link(s.home.join("config"), s.home.join("alias")).unwrap();
    fs::write(s.repo.join("u/src"), "new").unwrap();
    assert_eq!(s.run(&s.repo, &["apply"], 3)["code"], "E_TARGET_HARDLINK");
    assert_eq!(fs::read(s.home.join("alias")).unwrap(), b"initial\n");
}

#[test]
fn template_escaping_file_glob_default_direction_and_persistent_profile() {
    let s = Site::new();
    fs::write(
        s.repo.join("situ.toml"),
        r#"repo_id='demo'
[defaults]
direction='two_way'
[features]
optional=['work']
[profiles.office]
features=['work']
[profiles.office.vars]
greeting='hello-office'
[units]
u='u'
"#,
    )
    .unwrap();
    let tree = s.repo.join("u/tree/sub");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("a.txt"), "alpha\n").unwrap();
    let outside = s.repo.join("u/outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("outside.txt"), "not a glob source").unwrap();
    symlink(&outside, tree.join("linked-dir")).unwrap();
    symlink(outside.join("outside.txt"), tree.join("linked.txt")).unwrap();
    fs::write(s.repo.join("u/regular.txt"), "initial\n").unwrap();
    fs::write(
        s.repo.join("u/tmpl"),
        "echo $$ ${greeting} $${PATH} ${os}\n",
    )
    .unwrap();
    fs::write(
        s.repo.join("u/unit.toml"),
        r#"[unit]
name='u'
[[resources]]
type='link'
source='src'
target='${home}/linked'
[[resources]]
type='file'
template='tmpl'
target='${home}/rendered.sh'
direction='one_way'
when={os=['unix'], feature='work'}
on_remove='prune'
[[resources]]
type='file'
source_glob='tree/**/*.txt'
target_dir='${home}/copied'
direction='one_way'
on_remove='prune'
[[resources]]
type='file'
source='regular.txt'
target='${home}/regular'
when={os=['unix']}
"#,
    )
    .unwrap();

    // Activate persistent profile and apply.
    let prof = s.run(&s.repo, &["profile", "set", "office"], 0);
    assert_eq!(prof["active_profile"], "office");
    s.run(&s.repo, &["apply"], 0);

    // Default direction='two_way' does not break links.
    assert!(s.home.join("linked").is_symlink());
    // Escaped $${PATH} becomes literal ${PATH}, $$ stays $$, vars expand.
    let rendered = fs::read_to_string(s.home.join("rendered.sh")).unwrap();
    assert!(
        rendered.starts_with("echo $$ hello-office ${PATH} "),
        "{rendered}"
    );
    // File source_glob copies files into target_dir.
    assert_eq!(
        fs::read_to_string(s.home.join("copied/sub/a.txt")).unwrap(),
        "alpha\n"
    );
    assert!(!s.home.join("copied/sub/linked-dir").exists());
    assert!(!s.home.join("copied/sub/linked.txt").exists());
    // Non-private regular files inherit umask instead of forced 0o600.
    let baseline = s.home.join("umask-probe");
    fs::write(&baseline, b"x").unwrap();
    assert_eq!(
        fs::metadata(s.home.join("regular"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        fs::metadata(&baseline).unwrap().permissions().mode() & 0o777
    );
    // two_way pull works even when resource declares when={os=['unix']}.
    fs::write(s.home.join("regular"), "edited-locally\n").unwrap();
    let diff = s.run(&s.repo, &["pull-diff", "--only-drift", "--diff"], 0);
    assert!(
        diff["diffs"][0]["unified"]
            .as_str()
            .is_some_and(|u| u.contains("+edited-locally")),
        "{diff}"
    );
    s.run(&s.repo, &["pull", "--only-drift"], 0);
    assert_eq!(
        fs::read_to_string(s.repo.join("u/regular.txt")).unwrap(),
        "edited-locally\n"
    );

    // Clearing persistent profile prunes resources gated on its feature (not skipped as temporary).
    s.run(&s.repo, &["profile", "clear"], 0);
    s.run(&s.repo, &["apply"], 0);
    assert!(!s.home.join("rendered.sh").exists());
}
