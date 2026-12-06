use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

struct Fixture {
    _dir: tempfile::TempDir,
    repo: PathBuf,
    home: PathBuf,
    state: PathBuf,
}
impl Fixture {
    fn new(unit: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().canonicalize().unwrap();
        let repo = p.join("repo");
        let home = p.join("home");
        let state = p.join("state");
        fs::create_dir_all(repo.join("u")).unwrap();
        fs::create_dir(&home).unwrap();
        fs::write(repo.join("situ.toml"), "repo_id='diag'\n[units]\nu='u'\n").unwrap();
        fs::write(repo.join("u/unit.toml"), unit).unwrap();
        Self {
            _dir: dir,
            repo,
            home,
            state,
        }
    }
    fn run(&self, args: &[&str], status: i32) -> Output {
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
        assert_eq!(out.status.code(), Some(status), "{out:?}");
        out
    }
}
fn doc(out: Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}
fn follow(res: &Value, status: i32) -> Value {
    assert_eq!(res["policy"], "ask_user");
    let argv = res["argv"].as_array().unwrap();
    assert_eq!(argv[0], "situ");
    let out = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(argv[1..].iter().map(|s| s.as_str().unwrap()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(status), "{out:?}");
    doc(out)
}
#[test]
fn static_issues_point_to_the_actual_manifest_spans_even_in_event_mode() {
    let f = Fixture::new(
        "[unit]\nname='u'\n# [[resources]] is not a declaration\n\n[[resources]]\ntype='file'\ntarget='${home}/never'\n",
    );
    let v = doc(f.run(&["validate", "--json"], 3));
    let i = &v["items"][0];
    assert_eq!(i["code"], "E_RESOURCE_SOURCE");
    assert_eq!(i["origin"]["line"], 5);
    assert_eq!(i["origin"]["column"], 1);
    assert_eq!(
        i["origin"]["file"],
        f.repo.join("u/unit.toml").to_str().unwrap()
    );
    assert_eq!(v["summary"]["by_status"]["blocked"], 1);
    fs::write(
        f.repo.join("u/unit.toml"),
        "[unit]\nname='u'\n\n  @invalid = 'PRIVATE_INVALID_TOML'\n",
    )
    .unwrap();
    let out = f.run(&["validate", "--json-events"], 3);
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(!s.contains("PRIVATE_INVALID_TOML"));
    let events = s
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(events.first().unwrap()["event"], "preflight");
    assert_eq!(events.last().unwrap()["event"], "summary");
    let v = &events.last().unwrap()["data"];
    let i = &v["items"][0];
    assert_eq!(i["code"], "E_MANIFEST_INVALID");
    assert_eq!(i["origin"]["line"], 4);
    assert_eq!(i["origin"]["column"], 3);
    assert_eq!(*v, doc(f.run(&["validate", "--json"], 3)));
    assert!(!f.state.exists());
}
#[test]
fn approved_side_choice_changes_only_one_atom_and_expires_if_that_atom_changes() {
    let f = Fixture::new(
        "[unit]\nname='u'\n[[resources]]\ntype='file'\nsource='a'\ntarget='${home}/a'\ndirection='two_way'\nsensitive=true\n[[resources]]\ntype='file'\nsource='b'\ntarget='${home}/b'\ndirection='two_way'\n",
    );
    for name in ["a", "b"] {
        fs::write(f.repo.join("u").join(name), "PRIVATE_REPO").unwrap();
        fs::write(f.home.join(name), "PRIVATE_LOCAL").unwrap();
    }
    let raw = f.run(&["plan", "--json"], 3).stdout;
    assert_eq!(raw.iter().filter(|&&b| b == b'\n').count(), 1);
    assert_eq!(raw, f.run(&["plan", "--json"], 3).stdout);
    let blocked: Value = serde_json::from_slice(&raw).unwrap();
    assert!(!blocked.to_string().contains("PRIVATE_"));
    let items = blocked["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let a = items
        .iter()
        .find(|i| i["target"] == f.home.join("a").to_str().unwrap())
        .unwrap();
    assert_eq!(a["origin"]["line"], 3);
    assert_eq!(a["local"], "[redacted]");
    assert!(
        blocked["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["target"] == a["target"] && r["local"] == "[redacted]")
    );
    let rs = a["resolutions"].as_array().unwrap();
    let repo = rs.iter().find(|r| r["id"] == "prefer-repo").unwrap();
    let local = rs.iter().find(|r| r["id"] == "prefer-local").unwrap();
    let preview = follow(repo, 0);
    let stale = &preview["resolutions"][0];
    assert!(
        stale["argv"]
            .as_array()
            .unwrap()
            .contains(&preview["plan_digest"])
    );
    fs::write(f.home.join("a"), "PRIVATE_NEW").unwrap();
    assert_eq!(follow(stale, 3)["code"], "E_PLAN_CHANGED");
    let preview = follow(local, 0);
    let approved = &preview["resolutions"][0];
    assert!(
        approved["argv"]
            .as_array()
            .unwrap()
            .contains(&preview["plan_digest"])
    );
    let done = follow(approved, 0);
    assert!(!done.to_string().contains("PRIVATE_"));
    assert_eq!(fs::read(f.repo.join("u/a")).unwrap(), b"PRIVATE_NEW");
    assert_eq!(fs::read(f.repo.join("u/b")).unwrap(), b"PRIVATE_REPO");
    assert_eq!(fs::read(f.home.join("b")).unwrap(), b"PRIVATE_LOCAL");
    fs::write(f.home.join("a"), "PRIVATE_WATCH").unwrap();
    let watch = doc(f.run(
        &[
            "watch",
            "--once",
            "u",
            "--only",
            f.home.join("a").to_str().unwrap(),
            "--json-events",
        ],
        0,
    ));
    assert_eq!(watch["summary"]["items"], 1);
    assert_eq!(watch["atoms"][0]["local"], "[redacted]");
    assert_eq!(fs::read(f.repo.join("u/a")).unwrap(), b"PRIVATE_NEW");
    let args = watch["resolutions"][0]["argv"].as_array().unwrap();
    assert!(args.contains(&watch["plan_digest"]));
    assert!(args.iter().any(|v| v == "--only-drift"));
}

#[test]
fn shared_resolution_from_reverse_preview_never_scopes_by_selector_alone() {
    let body = |name: &str| {
        format!(
            "[[resources]]\ntype='patch'\ndirection='two_way'\nformat='json'\ntarget='${{home}}/{name}'\nlock_strategy={{file='${{home}}/{name}.lock'}}\n[resources.set]\nzoom=1\n"
        )
    };
    let f = Fixture::new(&format!(
        "[unit]\nname='u'\n{}{}",
        body("first"),
        body("second")
    ));
    let bytes = br#"{"zoom":2,"unowned":"PRIVATE_SIBLING"}"#;
    for n in ["first", "second"] {
        fs::write(f.home.join(n), bytes).unwrap();
        fs::write(f.home.join(format!("{n}.lock")), "").unwrap();
    }
    let blocked = doc(f.run(&["pull-diff", "--json"], 3));
    assert!(!blocked.to_string().contains("PRIVATE_SIBLING"));
    let first = blocked["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["target"] == f.home.join("first").to_str().unwrap())
        .unwrap();
    let preview = follow(
        first["resolutions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "prefer-repo")
            .unwrap(),
        0,
    );
    let done = follow(&preview["resolutions"][0], 0);
    assert!(!done.to_string().contains("PRIVATE_SIBLING"));
    let after: Value = serde_json::from_slice(&fs::read(f.home.join("first")).unwrap()).unwrap();
    assert_eq!(after["zoom"], 1);
    assert_eq!(after["unowned"], "PRIVATE_SIBLING");
    assert_eq!(fs::read(f.home.join("second")).unwrap(), bytes);
}

#[test]
fn health_never_echoes_plugin_text_and_static_validation_defers_the_probe() {
    let f = Fixture::new("[unit]\nname='u'\n[[effects]]\nname='check'\neffector='fixture'\n");
    let dir = f.repo.join("lua/fixture");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("init.lua"), "return situ.effector({})").unwrap();
    fs::write(
        dir.join("health.lua"),
        "return function(req) return {checks={situ.health.error('PRIVATE_UNOWNED')}} end",
    )
    .unwrap();
    let static_doc = doc(f.run(&["validate", "--json"], 0));
    assert_eq!(static_doc["items"][0]["status"], "deferred");
    assert!(!f.state.exists());
    f.run(&["trust"], 0);
    let out = f.run(&["health", "--json-events"], 3);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("PRIVATE_UNOWNED"));
    let event: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    let item = &event["data"]["items"][0];
    assert_eq!(item["status"], "blocked");
    assert_eq!(item["origin"]["line"], 3);
    assert!(!item["resolutions"].as_array().unwrap().is_empty());
}

#[test]
fn writer_mismatch_streams_a_nonfatal_warning_without_suggesting_a_write() {
    let mut f = Fixture::new(
        "[unit]\nname='u'\n[[resources]]\ntype='file'\ncontent='initial'\ntarget='${home}/file'\n",
    );
    f.run(&["apply"], 0);
    let other = f.repo.with_file_name("other");
    fs::rename(&f.repo, &other).unwrap();
    f.repo = other;
    let unit = f.repo.join("u/unit.toml");
    let src = fs::read_to_string(&unit).unwrap();
    fs::write(unit, src.replace("initial", "changed")).unwrap();
    let out = f.run(&["plan", "--json-events"], 0);
    let events = std::str::from_utf8(&out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .collect::<Vec<_>>();
    let warning = &events.iter().find(|e| e["event"] == "warning").unwrap()["data"];
    let report = &events.last().unwrap()["data"];
    assert_eq!(warning["code"], "W_WORKTREE_MISMATCH");
    assert!(report["warnings"].as_array().unwrap().contains(warning));
    assert_eq!(report["summary"]["exit_code"], 0);
    assert!(report["resolutions"].is_null());
    assert_eq!(fs::read(f.home.join("file")).unwrap(), b"initial");
}

#[test]
fn init_completions_human_output_static_validation_and_skill_events() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("fresh");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir(&home).unwrap();

    // situ init scaffolds a valid repo.
    let init = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(["--repo", repo.to_str().unwrap(), "--json", "init"])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));
    let init_doc = doc(init);
    assert_eq!(init_doc["initialized"], true);

    // situ validate passes on scaffolded repo and catches static feature/os mistakes.
    let ok = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(["--repo", repo.to_str().unwrap(), "--json", "validate"])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));

    // Human mode renders readable summary and unified diff.
    let human_plan = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--human",
            "plan",
            "--diff",
        ])
        .output()
        .unwrap();
    assert_eq!(human_plan.status.code(), Some(0));
    let text = String::from_utf8(human_plan.stdout).unwrap();
    assert!(text.contains("situ: success"), "{text}");
    assert!(text.contains("+Hello from situ"), "{text}");
    assert!(text.contains("plan_digest:"), "{text}");

    // Static validate catches unknown when.feature without touching state.
    fs::write(
        repo.join("example/unit.toml"),
        "[unit]\nname='example'\n[[resources]]\ntype='file'\nsource='greeting.txt'\ntarget='${home}/g'\nwhen={feature='missing'}\n",
    )
    .unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(["--repo", repo.to_str().unwrap(), "--json", "validate"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(3));
    assert_eq!(doc(bad)["items"][0]["code"], "E_FEATURE_UNKNOWN");

    // --json-events on skill emits pure valid NDJSON (no mixed plain text).
    let skill = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(["--json-events", "skill"])
        .output()
        .unwrap();
    assert_eq!(skill.status.code(), Some(0));
    for line in String::from_utf8(skill.stdout).unwrap().lines() {
        serde_json::from_str::<Value>(line).unwrap();
    }

    // --json-events on schema --lua-meta does not prepend stray preflight JSON.
    let meta = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(["--json-events", "schema", "--lua-meta"])
        .output()
        .unwrap();
    assert_eq!(meta.status.code(), Some(0));
    assert!(
        String::from_utf8(meta.stdout)
            .unwrap()
            .starts_with("---@meta")
    );

    // completions outputs shell script.
    let comp = Command::new(env!("CARGO_BIN_EXE_situ"))
        .args(["completions", "zsh"])
        .output()
        .unwrap();
    assert_eq!(comp.status.code(), Some(0));
    assert!(
        String::from_utf8(comp.stdout)
            .unwrap()
            .contains("#compdef situ")
    );
}
