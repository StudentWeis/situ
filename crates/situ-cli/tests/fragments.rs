use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command};
struct Site {
    _dir: tempfile::TempDir,
    repo: PathBuf,
    home: PathBuf,
    state: PathBuf,
}
impl Site {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("u")).unwrap();
        fs::create_dir(&home).unwrap();
        fs::write(home.join("app.lock"), "").unwrap();
        fs::write(repo.join("situ.toml"), "repo_id='demo'\n[units]\nu='u'\n").unwrap();
        Self {
            _dir: dir,
            repo,
            home,
            state: root.join("state"),
        }
    }
    fn unit(&self, body: &str) {
        fs::write(
            self.repo.join("u/unit.toml"),
            format!("[unit]\nname='u'\n{body}"),
        )
        .unwrap()
    }
    fn run(&self, args: &[&str], status: i32) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_situ"))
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
            Some(status),
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn doc(&self) -> PathBuf {
        self.home.join("settings")
    }
    fn text(&self) -> String {
        fs::read_to_string(self.doc()).unwrap()
    }
    fn patch(&self, fmt: &str, body: &str) {
        self.unit(&format!("[[resources]]\ntype='patch'\ndirection='two_way'\nformat='{fmt}'\ntarget='${{home}}/settings'\nlock_strategy={{file='${{home}}/app.lock'}}\non_remove='prune'\n{body}"))
    }
}
#[test]
fn unsupported_elevate_field_is_rejected_without_touching_target_or_state() {
    for body in [
        "[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='json'\ntarget='${home}/settings'\nlock_strategy={file='${home}/app.lock'}\nset={owned=9}",
        "[[resources]]\ntype='file'\nelevate=true\ncontent='changed'\ntarget='${home}/settings'",
    ] {
        let site = Site::new();
        fs::write(site.doc(), r#"{"owned":7}"#).unwrap();
        site.unit(body);
        let plan = site.run(&["plan", "--json"], 3);
        assert!(plan.to_string().contains("E_MANIFEST_INVALID"));
        assert_eq!(site.text(), r#"{"owned":7}"#);
        assert!(!site.state.exists());
    }
}

const ARRAYS: &str = r#"[[resources.lists]]
path=['ignore']
mode='union'
values=['mine','added','removed']
[[resources.lists]]
path=['profiles']
mode='merge_by'
match_key='id'
values=[{id='work',font=12},{id='new',editor={font=10}}]
[[resources.lists]]
path=['replace']
mode='replace'
values=[1,2]
"#;
#[test]
fn pull_and_prune_only_owned_array_members() {
    let s = Site::new();
    s.patch("json", ARRAYS);
    fs::write(
        s.doc(),
        r#"{"ignore":["mine","other"],"profiles":[{"id":"work","width":400}],"ui":"keep"}"#,
    )
    .unwrap();
    s.run(&["apply"], 0);
    let mut doc: Value = serde_json::from_str(&s.text()).unwrap();
    assert_eq!(
        doc["profiles"],
        json!([{"id":"work","width":400,"font":12},{"id":"new","editor":{"font":10}}])
    );
    assert_eq!(doc["replace"], json!([1, 2]));
    assert_eq!(doc["ignore"], json!(["mine", "other", "added", "removed"]));
    doc["ignore"] = json!(["other", "mine", "added", "local"]);
    doc["profiles"][0]["font"] = json!(16);
    doc["replace"] = json!([3]);
    fs::write(s.doc(), doc.to_string()).unwrap();
    s.run(&["pull", "u", "--only-drift"], 0);
    let manifest = fs::read_to_string(s.repo.join("u/unit.toml")).unwrap();
    assert!(
        !manifest.contains("removed") && !manifest.contains("local") && !manifest.contains("width")
    );
    s.run(&["status"], 0);
    s.unit("");
    s.run(&["apply"], 0);
    let after: Value = serde_json::from_str(&s.text()).unwrap();
    assert_eq!(
        after,
        json!({"ignore":["other","mine","local"],"profiles":[{"id":"work","width":400}],"ui":"keep"})
    );
}
#[test]
fn duplicate_match_key_and_both_sides_changed_block_without_replacing() {
    let s = Site::new();
    let list = "[[resources.lists]]\npath=['items']\nmode='merge_by'\nmatch_key='key'\nvalues=[{key='one', x=1}]\n";
    s.patch("jsonc", list);
    let duplicate = "{\"items\":[{\"key\":\"mine\"},{\"key\":\"mine\"}]}";
    fs::write(s.doc(), duplicate).unwrap();
    s.run(&["apply"], 3);
    assert_eq!(s.text(), duplicate);
    fs::write(s.doc(), "{\n  // keep comment\n  \"items\": []\n}\n").unwrap();
    s.run(&["apply"], 0);
    assert!(s.text().contains("// keep comment"));
    let before = "{\"items\":[{\"key\":\"one\",\"x\":2,\"local\":true}]}";
    fs::write(s.doc(), before).unwrap();
    s.patch("jsonc", &list.replace("x=1", "x=3"));
    s.run(&["apply"], 3);
    s.run(&["pull", "u"], 3);
    assert_eq!(s.text(), before);
    s.run(&["pull", "u", "--only-drift", "--prefer-local"], 3);
    s.run(&["pull", "u", "--prefer-local"], 0);
    let manifest = fs::read_to_string(s.repo.join("u/unit.toml")).unwrap();
    assert!(manifest.contains("x=2") && !manifest.contains("local"));
    s.run(&["status"], 0);
}
#[test]
fn doter_patch_import_requires_a_witness_and_never_writes_the_target() {
    let s = Site::new();
    s.patch("json", "[resources.set]\nzoom=10\n");
    fs::write(s.doc(), "{\"zoom\":17,\"ui\":true}").unwrap();
    let entry = |hash: &str| json!({s.doc().to_str().unwrap(): {"patch:[\"zoom\"]":{"repo":"demo","unit":"u","hash":hash}}});
    let legacy = s.home.join("legacy.json");
    fs::write(&legacy, entry("wrong").to_string()).unwrap();
    s.run(
        &["migrate-doter", "u", "--from", legacy.to_str().unwrap()],
        3,
    );
    let old = blake3::hash(b"10").to_hex().to_string();
    fs::write(&legacy, entry(&old).to_string()).unwrap();
    s.run(
        &["migrate-doter", "u", "--from", legacy.to_str().unwrap()],
        0,
    );
    assert_eq!(s.text(), "{\"zoom\":17,\"ui\":true}");
    s.run(&["pull", "u", "--only-drift"], 0);
    let manifest = fs::read_to_string(s.repo.join("u/unit.toml")).unwrap();
    assert!(manifest.contains("zoom=17") && !manifest.contains("ui"));
}
#[test]
fn selecting_one_conflict_never_takes_over_a_sibling() {
    let s = Site::new();
    s.patch("json", "[resources.set]\na=1\nb=2\n");
    fs::write(s.doc(), r#"{"a":30,"b":40,"extra":true}"#).unwrap();
    let plan = s.run(&["plan"], 3);
    let atom = &plan["shared"][s.doc().to_str().unwrap()]["atoms"][r#"{"Field":["a"]}"#];
    let id = atom["id"].as_str().unwrap();
    s.run(&["adopt", "u", "--only", id, "--from-local"], 0);
    s.run(&["apply", "u", "--only", id], 0);
    assert_eq!(
        serde_json::from_str::<Value>(&s.text()).unwrap(),
        json!({"a":1,"b":40,"extra":true})
    );
    s.run(&["plan"], 3);
}
#[test]
fn toml_array_of_tables_retains_row_metadata_and_comments() {
    let s = Site::new();
    s.patch("toml","[[resources.lists]]\npath=['tasks']\nmode='merge_by'\nmatch_key='id'\nvalues=[{id='old',enabled=true},{id='created',enabled=true}]\n");
    let before = "[[tasks]]\nid = 'old' # existing row\nlabel = 'mine'\n";
    fs::write(s.doc(), before).unwrap();
    s.run(&["apply"], 0);
    assert!(s.text().contains("id = 'old' # existing row"));
    s.unit("");
    s.run(&["apply"], 0);
    assert_eq!(s.text(), before);
}
#[test]
fn historical_lines_migrate_in_place_and_pull_a_literal_block() {
    let s = Site::new();
    let block = "[[resources]]\ntype='block'\ndirection='two_way'\ntarget='${home}/settings'\nlock_strategy={file='${home}/app.lock'}\nmarker='current'\ncontent='export X=1'\nlegacy_markers=['previous']\nadopt_lines=['export X=1']\n";
    for legacy in [
        "# >>> previous\r\nexport X=1\r\n# <<< previous",
        "export X=1",
    ] {
        let case = Site::new();
        case.unit(&block.replace("content='export X=1'", "content='export X=9'"));
        fs::write(
            case.doc(),
            format!("\u{feff}before\r\n{legacy}\r\nafter\r\n"),
        )
        .unwrap();
        case.run(&["apply"], 0);
        let expected =
            "\u{feff}before\r\n# >>> current\r\nexport X=9\r\n# <<< current\r\nafter\r\n";
        assert_eq!(case.text(), expected);
        fs::write(case.doc(), expected.replace("X=9", "X=2")).unwrap();
        case.run(&["pull", "u"], 0);
        case.run(&["status"], 0);
        assert!(
            fs::read_to_string(case.repo.join("u/unit.toml"))
                .unwrap()
                .contains("X=2")
        );
    }
    s.unit(block);
    let ambiguous = "export X=1\nkeep\nexport X=1\n";
    fs::write(s.doc(), ambiguous).unwrap();
    s.run(&["apply"], 3);
    assert_eq!(s.text(), ambiguous);
}
#[test]
fn patch_if_missing_skip_defers_until_target_exists() {
    let s = Site::new();
    s.unit(
        "[[resources]]\ntype='patch'\ndirection='one_way'\nformat='json'\ntarget='${home}/settings'\nif_missing='skip'\n[resources.set]\nflags.enabled = true\n",
    );
    let status = s.run(&["--json", "status"], 0);
    assert_eq!(status["items"][0]["status"], "skipped");
    s.run(&["--json", "apply"], 0);
    assert!(!s.doc().exists());
    assert!(!s.state.join("situ/repos/demo.json").exists());

    fs::write(s.doc(), r#"{"existing": 1}"#).unwrap();
    s.run(&["--json", "status"], 2);
    s.run(&["--json", "apply"], 0);
    assert_eq!(
        serde_json::from_str::<Value>(&s.text()).unwrap(),
        json!({"existing": 1, "flags": {"enabled": true}})
    );
    s.run(&["--json", "status"], 0);

    // If the application removes its own file later, keep skipping without recreating a stub.
    fs::remove_file(s.doc()).unwrap();
    let skipped = s.run(&["--json", "status"], 0);
    assert_eq!(skipped["items"][0]["status"], "skipped");
    s.run(&["--json", "apply"], 0);
    assert!(!s.doc().exists());
}

#[test]
fn block_allows_shell_herestring_and_ini_patch_preserves_comments_and_privacy() {
    let s = Site::new();
    let rc = s.home.join("zshrc");
    let gitcfg = s.home.join("gitconfig");
    fs::write(&gitcfg, "# top\n[user]\n\tname = Old\n\t; keep\n").unwrap();
    s.unit(
        r#"[[resources]]
type='block'
target='${home}/zshrc'
marker='shell'
content='read -r upper <<< "$input"'
[[resources]]
type='patch'
format='ini'
target='${home}/gitconfig'
sensitive=true
private=true
[resources.set.user]
name='New'
email='new@example.com'
"#,
    );
    let plan = s.run(&["--json", "plan", "--diff", "--prefer-repo", "u"], 0);
    let diffs = plan["diffs"].as_array().unwrap();
    assert!(
        diffs
            .iter()
            .any(|d| d["target"] == gitcfg.to_str().unwrap() && d["redacted"] == true),
        "{plan}"
    );
    assert!(
        diffs.iter().any(|d| d["target"] == rc.to_str().unwrap()
            && d["unified"]
                .as_str()
                .is_some_and(|u| u.contains("read -r upper <<<"))),
        "{plan}"
    );
    assert!(!plan.to_string().contains("new@example.com"));
    s.run(&["--json", "apply", "--prefer-repo", "u"], 0);
    assert!(
        fs::read_to_string(&rc)
            .unwrap()
            .contains("read -r upper <<< \"$input\"")
    );
    let updated = fs::read_to_string(&gitcfg).unwrap();
    assert!(updated.contains("# top"));
    assert!(updated.contains("; keep"));
    assert!(updated.contains("\tname = New"));
    assert!(updated.contains("\temail = new@example.com"));
    assert!(situ_pal::is_private(&gitcfg).unwrap());
}
