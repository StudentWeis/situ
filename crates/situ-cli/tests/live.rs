use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};
use tempfile::TempDir;

struct Repo {
    _temp: TempDir,
    root: PathBuf,
    home: PathBuf,
    state: PathBuf,
}
impl Repo {
    fn new(unit: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let home = temp.path().join("home");
        let state = temp.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&home).unwrap();
        fs::create_dir(root.join("unit")).unwrap();
        fs::write(
            root.join("situ.toml"),
            "repo_id='live-test'\n[units]\napp='unit'\n",
        )
        .unwrap();
        fs::write(
            root.join("unit/unit.toml"),
            format!("[unit]\nname='app'\n{unit}"),
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            home,
            state,
        }
    }
    fn run(&self, args: &[&str], code: i32) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_situ"))
            .arg("--repo")
            .arg(&self.root)
            .arg("--home")
            .arg(&self.home)
            .arg("--state-dir")
            .arg(&self.state)
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    #[cfg(unix)]
    fn external_command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_situ"));
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .args(["--repo"])
            .arg(&self.root)
            .arg("--state-dir")
            .arg(&self.state)
            .args(["--json"]);
        cmd
    }
    #[cfg(unix)]
    fn external(&self, args: &[&str], expected: i32) -> Value {
        let o = self.external_command().args(args).output().unwrap();
        assert_eq!(
            o.status.code(),
            Some(expected),
            "{} {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).unwrap()
    }
    fn ledger(&self) -> Value {
        serde_json::from_slice(&fs::read(self.state.join("situ/repos/live-test.json")).unwrap())
            .unwrap()
    }
    fn lua(&self, name: &str, src: &str) {
        let dir = self.root.join("lua").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("init.lua"), src).unwrap();
    }
}
#[test]
fn health_keeps_describe_only_separate_from_a_blocked_probe() {
    let repo = Repo::new(
        r#"[[effects]]
name='native'
effector='launchd'
[[effects]]
name='check'
effector='fixture'
"#,
    );
    repo.lua("fixture", "return situ.effector({})");
    fs::write(
        repo.root.join("lua/fixture/health.lua"),
        "return function(req) return {checks={situ.health.error('offline')}} end",
    )
    .unwrap();
    repo.run(&["trust"], 0);
    let report = repo.run(&["health"], 3);
    assert_eq!(report["checks"][0]["status"], "not_checked");
    assert_eq!(report["checks"][1]["status"], "blocked");
    assert_eq!(report["checks"][1]["check"]["status"], "blocked");
}

#[test]
fn approval_binds_resolved_claims_action_and_authorization() {
    let repo = Repo::new(
        r#"[[effects]]
name='watch'
effector='fixture'
[effects.params]
path='${home}/first'
"#,
    );
    let plugin = r#"return situ.effector({claims={{kind='file',param='path'}},inspect=function(req)return {status='pending'}end})"#;
    repo.lua("fixture", plugin);
    repo.run(&["trust"], 0);
    for change in ["claim", "action", "auth"] {
        let before = repo.run(&["plan"], 0);
        match change {
            "claim" => {
                let p = repo.root.join("unit/unit.toml");
                fs::write(
                    &p,
                    fs::read_to_string(&p).unwrap().replace("/first", "/second"),
                )
                .unwrap();
            }
            "action" => {
                repo.lua("fixture", &format!("{plugin}\n-- revision"));
                repo.run(&["trust"], 0);
            }
            "auth" => {
                repo.run(&["trust", "--repo-path"], 0);
            }
            _ => unreachable!(),
        }
        let out = repo.run(
            &[
                "apply",
                "--expect-plan",
                before["plan_digest"].as_str().unwrap(),
            ],
            3,
        );
        assert!(out.to_string().contains("E_PLAN_CHANGED"), "{out}");
        assert!(!repo.state.join("situ/repos/live-test.json").exists());
        assert_eq!(fs::read_dir(&repo.home).unwrap().count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn single_link_alias_of_another_repos_retained_plugin_blocks_every_writer() {
    let old = r#"[[effects]]
name='writer'
effector='fixture'
[effects.params]
path='${home}/old/file'
"#;
    let repo = Repo::new(old);
    repo.lua("fixture",r#"return situ.effector({
 claims={{kind='file',param='path'}},
 inspect=function(req) return {status=situ.fs.exists(req.params.path) and 'ok' or 'pending'} end,
 apply=function(req) situ.fs.write_atomic(req.params.path,'original=1');return {committed=true,settled=true} end})"#);
    fs::create_dir(repo.home.join("old")).unwrap();
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    let old_ledger = repo.ledger();
    fs::rename(repo.home.join("old"), repo.home.join("new")).unwrap();
    std::os::unix::fs::symlink(repo.home.join("new"), repo.home.join("old")).unwrap();
    let new = repo.home.join("new/file");
    assert_eq!(situ_pal::file_identity(&new).unwrap().1, 1);
    fs::write(
        repo.root.join("situ.toml"),
        "repo_id='second'\n[units]\napp='unit'",
    )
    .unwrap();
    fs::write(repo.root.join("unit/src"), "replacement").unwrap();
    fs::write(repo.home.join("app.lock"), "").unwrap();
    for declaration in [
        old.replace("/old/file", "/new/file"),
        r#"[[resources]]
type='file'
target='${home}/new/file'
source='src'
"#
        .into(),
        r#"[[resources]]
type='patch'
format='toml'
target='${home}/new/file'
lock_strategy={file='${home}/app.lock'}
[resources.set]
extra=2
"#
        .into(),
    ] {
        fs::write(
            repo.root.join("unit/unit.toml"),
            format!("[unit]\nname='app'\n{declaration}"),
        )
        .unwrap();
        repo.run(&["trust"], 0);
        let out = repo.run(&["--prefer-repo", "apply"], 3);
        assert!(out.to_string().contains("E_OWNER_CONFLICT"), "{out}");
        assert_eq!(fs::read_to_string(&new).unwrap(), "original=1");
        assert_eq!(repo.ledger(), old_ledger);
    }
}

#[test]
fn unknown_store_is_not_reissued_after_goal_and_trust_change() {
    let declaration = r#"
[[stores]]
name="settings"
store="prefs"
[stores.params]
path="${home}/dispatch"
credential="private-inspection-param"
[stores.values]
color={type="string",value="red"}
"#;
    let repo = Repo::new(declaration);
    let plugin = r#"return situ.store({
 claims={{kind='file',param='path'}}, capabilities={read=true,apply=true,pull=true,stage='files',concurrency='atomic'},
 read_batch=function(req) local i=req.items[1];return {items={{key=i.key,value={type='string',value='red'},activation='active',op_id=i.op_id,outcome='unknown'}}} end,
 apply_batch=function(req) local i=req.items[1];situ.fs.write_atomic(req.params.path,i.op_id);error('reply unavailable') end
 })"#;
    repo.lua("prefs", plugin);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    let manifest = repo.root.join("unit/unit.toml");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(&manifest, text.replace("\"red\"", "\"blue\"")).unwrap();
    repo.run(&["apply"], 1);
    let before = repo.ledger();
    assert!(!before.to_string().contains("private-inspection-param"));
    let dispatched = fs::read_to_string(repo.home.join("dispatch")).unwrap();
    let atom = before["stores"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    assert_eq!(atom["intent"]["op_id"], dispatched);
    for field in ["action_digest", "auth_digest"] {
        assert!(
            atom["intent"][field]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
    }
    fs::write(
        &manifest,
        text.replace("/dispatch", "/new")
            .replace("private-inspection-param", "new-private-param"),
    )
    .unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_STORE_OUTCOME_UNKNOWN")
    );
    assert_eq!(repo.ledger(), before);
    assert!(!repo.home.join("new").exists());
    fs::write(&manifest, text.replace("\"red\"", "\"green\"")).unwrap();
    // A freshly trusted replacement cannot certify what the original backend did.
    repo.lua(
        "prefs",
        &plugin.replace("outcome='unknown'", "outcome='committed'"),
    );
    repo.run(&["trust"], 0);
    let out = repo.run(&["apply"], 3);
    assert!(out.to_string().contains("E_STORE_OUTCOME_UNKNOWN"));
    assert_eq!(repo.ledger(), before);
    assert_eq!(
        fs::read_to_string(repo.home.join("dispatch")).unwrap(),
        dispatched
    );
    let plan = repo.run(&["plan"], 3);
    let job = &plan["live"]["jobs"][0];
    repo.run(
        &[
            "confirm",
            job["id"].as_str().unwrap(),
            "--outcome",
            "not_committed",
            "--expect-intent",
            job["evidence"]["intent_digest"].as_str().unwrap(),
        ],
        0,
    );
    assert!(repo.run(&["apply"], 1).to_string().contains("E_REPLAN"));
    assert_eq!(
        fs::read_to_string(repo.home.join("dispatch")).unwrap(),
        dispatched
    );
    repo.run(&["apply"], 1);
    assert_ne!(
        fs::read_to_string(repo.home.join("dispatch")).unwrap(),
        dispatched
    );
}
#[test]
fn removing_native_key_checks_the_baseline_and_releases_ownership() {
    let repo = Repo::new(
        r#"
[[stores]]
name='settings'
store='macos-defaults'
on_remove='prune'
[stores.params]
domain='test.situ'
[stores.values]
color={type='string',value='blue'}
"#,
    );
    repo.run(&["apply"], 0);
    let file = fs::read_dir(&repo.home)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let saved = fs::read(&file).unwrap();
    let mut drift: Value = serde_json::from_slice(&saved).unwrap();
    drift["value"]["value"] = "edited".into();
    fs::write(&file, serde_json::to_vec(&drift).unwrap()).unwrap();
    fs::write(repo.root.join("unit/unit.toml"), "[unit]\nname='app'\n").unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_LOCAL_DRIFT")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap(),
        drift
    );
    fs::write(&file, saved).unwrap();
    repo.run(&["apply"], 0);
    assert!(repo.ledger()["stores"].as_object().unwrap().is_empty());
    assert!(
        repo.ledger()["plugin_claims"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    assert!(serde_json::from_slice::<Value>(&fs::read(file).unwrap()).unwrap()["value"].is_null());
}
#[cfg(unix)]
#[test]
fn external_stdio_action_change_requires_new_trust_but_not_a_new_activation() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new(
        r#"
[[effects]]
name='notice'
effector='notice'
mode='on_input_change'
watch=['input']
[effects.params]
path='${home}/notice'
"#,
    );
    fs::write(repo.root.join("unit/input"), "version one").unwrap();
    fs::write(repo.root.join("situ.toml"),"repo_id='live-test'\n[external_plugins.notice]\nexecutable='notice.sh'\n[units]\napp='unit'").unwrap();
    let plugin = repo.root.join("notice.sh");
    let fixture = r#"#!/bin/sh
IFS= read -r line || exit 1
case "$line" in
 *'"method":"describe"'*) printf '%s\n' '{"claims":[{"kind":"file","param":"path"}]}' ;;
 *'"method":"inspect"'*) printf '%s\n' '{"status":"ok"}' ;;
 *'"method":"apply"'*) printf '%s\n' acknowledged >> "$HOME/notice"; printf '%s\n' '{"committed":true,"settled":true,"receipt":{"done":true}}' ;;
 *) exit 2 ;;
esac
"#;
    fs::write(&plugin, fixture).unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o700)).unwrap();
    repo.external(&["trust"], 0);
    repo.external(&["apply"], 0);
    assert_eq!(
        fs::read_to_string(repo.home.join("notice")).unwrap(),
        "acknowledged\n"
    );
    fs::write(&plugin, format!("{fixture}\n# v2")).unwrap();
    assert!(
        repo.external(&["status"], 3)
            .to_string()
            .contains("E_UNTRUSTED_REPO")
    );
    repo.external(&["trust"], 0);
    for query in ["status", "plan"] {
        assert!(
            repo.external(&[query], 0)
                .to_string()
                .contains("W_EFFECT_ACTION_CHANGED")
        );
    }
    repo.external(&["apply"], 0);
    assert_eq!(
        fs::read_to_string(repo.home.join("notice")).unwrap(),
        "acknowledged\n"
    );
    fs::write(repo.root.join("unit/input"), "version two").unwrap();
    repo.external(&["apply"], 0);
    assert_eq!(
        fs::read_to_string(repo.home.join("notice")).unwrap(),
        "acknowledged\nacknowledged\n"
    );
    let manifest = repo.root.join("unit/unit.toml");
    fs::write(
        &manifest,
        fs::read_to_string(&manifest)
            .unwrap()
            .replace("mode=", "action_version='2'\nmode="),
    )
    .unwrap();
    repo.external(&["apply"], 0);
    assert_eq!(
        fs::read_to_string(repo.home.join("notice")).unwrap(),
        "acknowledged\nacknowledged\nacknowledged\n"
    );
}
#[test]
fn dedup_resends_only_the_original_key_and_waits_for_settlement() {
    let repo = Repo::new(
        r#"
[[effects]]
name='dedup'
effector='queue'
[effects.params]
path='${home}/queue'
"#,
    );
    let plugin = r#"return situ.effector({
 unknown_recovery='dedup_op_id',claims={{kind='file',param='path'}},
 inspect=function(req)
   if situ.fs.exists(req.params.path..'.settled') then return {status='ok',previous_attempt='settled'} end
   if situ.fs.exists(req.params.path..'.accepted') then return {status='activating',previous_attempt='in_flight'} end
   return {status='pending',previous_attempt='unknown'}
 end,
 apply=function(req)
   if not situ.fs.exists(req.params.path) then situ.fs.write_atomic(req.params.path,req.attempt_id);error('connection closed') end
   assert(situ.fs.read(req.params.path)==req.attempt_id)
   if situ.fs.exists(req.params.path..'.reply') then
     if situ.fs.read(req.params.path..'.reply')=='lost' then error('reply lost') end
     return {committed=false,settled=true}
   end
   return {committed=true,settled=false,receipt={queued=true}}
 end})"#;
    repo.lua("queue", plugin);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    let key = fs::read_to_string(repo.home.join("queue")).unwrap();
    let original = repo.ledger();
    repo.lua("queue", &format!("{plugin}\n-- revised action"));
    repo.run(&["trust"], 0);
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_EFFECT_OUTCOME_UNKNOWN")
    );
    assert_eq!(repo.ledger(), original);
    repo.lua("queue", plugin);
    repo.run(&["trust"], 0);
    for reply in ["unconfirmed", "lost"] {
        fs::write(repo.home.join("queue.reply"), reply).unwrap();
        assert!(
            repo.run(&["apply"], 1)
                .to_string()
                .contains("E_EFFECT_OUTCOME_UNKNOWN")
        );
        assert_eq!(repo.ledger(), original);
    }
    fs::remove_file(repo.home.join("queue.reply")).unwrap();
    repo.run(&["apply"], 1);
    let s = repo.ledger();
    let a = &s["runtime"]["app/effect/dedup"];
    assert_eq!(a["state"], "verifying");
    assert_eq!(a["settled"], false);
    assert_eq!(a["dispatches"].as_array().unwrap().len(), 1);
    assert_eq!(a["dispatches"][0]["attempt_id"], key);
    fs::write(repo.home.join("queue.accepted"), "true").unwrap();
    repo.run(&["status"], 2);
    assert_eq!(repo.ledger(), s);
    fs::write(repo.home.join("queue.settled"), "true").unwrap();
    repo.run(&["status"], 0);
    assert_eq!(repo.ledger(), s);
    repo.run(&["apply"], 0);
    assert_eq!(
        repo.ledger()["runtime"]["app/effect/dedup"]["state"],
        "converged"
    );
}
#[test]
fn durable_terminal_reply_needs_only_a_target_recheck() {
    for keyed in [false, true] {
        let repo = Repo::new(
            "[[effects]]\nname='work'\neffector='worker'\n[effects.params]\npath='${home}/dispatches'",
        );
        let fixture = r#"return situ.effector({unknown_recovery='POLICY',claims={{kind='file',param='path'}},
 inspect=function(req)
   if situ.fs.exists(req.params.path..'.ok') then return {status='ok'} end
   if situ.fs.exists(req.params.path) and situ.fs.read(req.params.path):match('!$') then error('cannot recheck') end
   return {status='pending'}
 end,
 apply=function(req)
   local p=req.params.path
   if KEYED and not situ.fs.exists(p) then situ.fs.write_atomic(p,req.attempt_id);error('reply lost') end
   if situ.fs.exists(p) then assert(KEYED and situ.fs.read(p)==req.attempt_id) end
   situ.fs.write_atomic(p,req.attempt_id..'!');return {committed=true,settled=true,receipt={done=req.attempt_id}}
 end})"#;
        repo.lua(
            "worker",
            &fixture
                .replace("POLICY", if keyed { "dedup_op_id" } else { "block" })
                .replace("KEYED", if keyed { "true" } else { "false" }),
        );
        repo.run(&["trust"], 0);
        if keyed {
            repo.run(&["apply"], 1);
        }
        repo.run(&["apply"], 1);
        let before = repo.ledger();
        let state = &before["runtime"]["app/effect/work"];
        assert_eq!(state["state"], "verifying");
        assert_eq!(state["settled"], true);
        let key = &state["dispatches"][0]["attempt_id"];
        assert_eq!(
            fs::read_to_string(repo.home.join("dispatches")).unwrap(),
            format!("{}!", key.as_str().unwrap())
        );
        fs::write(repo.home.join("dispatches.ok"), "ready").unwrap();
        repo.run(&["apply"], 0);
        let ledger = repo.ledger();
        let recovered = &ledger["runtime"]["app/effect/work"];
        assert_eq!(recovered["state"], "converged");
        assert_eq!(&recovered["receipt"]["done"], key);
    }
}

#[test]
fn native_store_pull_requires_previewed_drift_and_preserves_neighboring_toml() {
    let repo = Repo::new(
        r#"
[[stores]]
name='settings'
store='macos-defaults'
direction='two_way'
[stores.params]
domain='test.situ'
[stores.values]
color={type='string',value='blue'} # keep user comment
"#,
    );
    repo.run(&["apply"], 0);
    let path = fs::read_dir(&repo.home)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut obs: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    obs["value"]["value"] = "green".into();
    fs::write(&path, serde_json::to_vec(&obs).unwrap()).unwrap();
    let preview = repo.run(&["pull-diff", "--only-drift"], 0);
    let plan = preview["plan_digest"].as_str().unwrap();
    assert!(!preview.to_string().contains("green"));
    obs["value"]["value"] = "pink".into();
    fs::write(&path, serde_json::to_vec(&obs).unwrap()).unwrap();
    repo.run(&["pull", "--only-drift", "--expect-plan", plan], 3);
    let manifest = repo.root.join("unit/unit.toml");
    assert!(
        fs::read_to_string(&manifest)
            .unwrap()
            .contains("value='blue'")
    );
    repo.run(&["pull", "--only-drift"], 0);
    let text = fs::read_to_string(&manifest).unwrap();
    assert!(text.contains("pink"));
    assert!(text.contains("# keep user comment"));
    repo.run(&["status"], 0);
}
#[test]
fn overlap_records_both_dispatches_and_never_treats_new_receipt_as_group_settlement() {
    let repo = Repo::new(
        r#"
[[effects]]
name='sync'
effector='work'
[effects.params]
path='${home}/worklog'
[[effects]]
name='then'
effector='successor'
[effects.params]
path='${home}/successor'
"#,
    );
    repo.lua("successor", r#"return situ.effector({claims={{kind='file',param='path'}},inspect=function(req)return {status=situ.fs.exists(req.params.path) and 'ok' or 'pending'} end,apply=function(req)situ.fs.write_atomic(req.params.path,'ran');return {committed=true,settled=true} end})"#);
    repo.lua("work",r#"return situ.effector({
 unknown_recovery='overlap_safe',claims={{kind='file',param='path'}},
 inspect=function(req)
   if #req.pending_dispatches==2 and situ.fs.exists(req.params.path..'.finished') and
      situ.fs.read(req.params.path..'.finished')==req.pending_dispatches[1].attempt_id..'/'..req.pending_dispatches[2].attempt_id then
     return {status='ok',previous_attempt='settled'}
   end
   if #req.pending_dispatches>1 then return {status='ok',previous_attempt='unknown'} end
   return {status='pending',previous_attempt='unknown'}
 end,
 apply=function(req)
   if not situ.fs.exists(req.params.path) then situ.fs.write_atomic(req.params.path,req.attempt_id);error('reply lost') end
   return {committed=true,settled=true,receipt={finished=req.attempt_id}}
 end})"#);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    repo.run(&["apply"], 1);
    let s = repo.ledger();
    let a = &s["runtime"]["app/effect/sync"];
    assert_eq!(a["settled"], false);
    let ds = a["dispatches"].as_array().unwrap();
    assert_eq!(ds.len(), 2);
    assert_ne!(ds[0]["attempt_id"], ds[1]["attempt_id"]);
    assert_eq!(ds[1]["receipt"]["finished"], ds[1]["attempt_id"]);
    assert!(
        repo.run(&["status"], 3)
            .to_string()
            .contains("E_EFFECT_OUTCOME_UNKNOWN")
    );
    repo.run(&["apply"], 3);
    assert_eq!(repo.ledger(), s);
    assert!(!repo.home.join("successor").exists());
    let first = fs::read_to_string(repo.home.join("worklog")).unwrap();
    assert_eq!(ds[0]["attempt_id"], first);
    fs::write(
        repo.home.join("worklog.finished"),
        format!("{first}/{}", ds[1]["attempt_id"].as_str().unwrap()),
    )
    .unwrap();
    repo.run(&["apply"], 0);
    assert_eq!(fs::read(repo.home.join("successor")).unwrap(), b"ran");
    assert_eq!(
        repo.ledger()["runtime"]["app/effect/sync"]["state"],
        "converged"
    );
}
const EFFECTS: &str = r#"
[[effects]]
name='first'
effector='testeffect'
[effects.params]
path='${home}/first'
[[effects]]
name='second'
effector='testeffect'
[effects.params]
path='${home}/second'
"#;
#[test]
fn interrupted_activation_keeps_checkpoint_and_blocks_following_effect() {
    let repo = Repo::new(EFFECTS);
    let plugin = r#"return situ.effector({claims={{kind='file',param='path'}}, inspect=function(req) if req.in_progress and situ.fs.exists(req.home..'/unavailable') then return {status='skipped'} end if situ.fs.exists(req.params.path) then return {status='ok'} end return {status='pending'} end, apply=function(req) situ.state.checkpoint({phase='started'});situ.fs.write_atomic(req.params.path,'written'); error('reply unavailable') end})"#;
    repo.lua("testeffect", plugin);
    let blocked = repo.run(&["plan"], 3);
    assert!(blocked.to_string().contains("E_UNTRUSTED_REPO"));
    assert!(!repo.home.join("first").exists());
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    assert_eq!(
        fs::read_to_string(repo.home.join("first")).unwrap(),
        "written"
    );
    assert!(!repo.home.join("second").exists());
    let before = repo.ledger();
    let attempt = &before["runtime"]["app/effect/first"];
    assert_eq!(attempt["state"], "in_progress");
    assert_eq!(attempt["dispatches"][0]["receipt"]["phase"], "started");
    fs::write(repo.home.join("unavailable"), "true").unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_EFFECT_OUTCOME_UNKNOWN")
    );
    assert_eq!(repo.ledger(), before);
    assert!(!repo.home.join("second").exists());
    fs::remove_file(repo.home.join("unavailable")).unwrap();
    let status = repo.run(&["status"], 3);
    assert!(status.to_string().contains("E_EFFECT_OUTCOME_UNKNOWN"));
    assert_eq!(repo.ledger(), before);
    repo.run(&["apply"], 3);
    assert_eq!(repo.ledger(), before);
    assert!(!repo.home.join("second").exists());
}
#[test]
fn changed_store_inspects_the_original_address_and_replans_only_after_proof() {
    let repo = Repo::new(
        r#"
[[stores]]
name='prefs'
store='fixture'
[stores.params]
path='${home}/A'
[stores.values]
color={type='string',value='confidential-value'}
"#,
    );
    repo.lua("fixture", r#"return situ.store({
 claims={{kind='file',param='path'}}, capabilities={read=true,apply=true,stage='files',concurrency='atomic'},
 read_batch=function(req)
   local i=req.items[1]
   local outcome='unknown'
   if i.op_id and situ.fs.exists(req.params.path) and situ.fs.read(req.params.path)==i.op_id then
      if situ.fs.exists(req.params.path..'.proof') then outcome='not_committed' end
   end
   return {items={{key=i.key,value=situ.json.decode("null"),activation='active',op_id=i.op_id,outcome=outcome}}}
 end,
 apply_batch=function(req) local i=req.items[1];situ.fs.write_atomic(req.params.path,i.op_id);error('reply lost') end
 })"#);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    let before = repo.ledger();
    assert!(!before.to_string().contains("confidential-value"));
    let a = repo.home.join("A");
    let op = fs::read_to_string(&a).unwrap();
    let manifest = repo.root.join("unit/unit.toml");
    fs::write(
        &manifest,
        fs::read_to_string(&manifest).unwrap().replace("/A", "/B"),
    )
    .unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_STORE_OUTCOME_UNKNOWN")
    );
    assert_eq!(repo.ledger(), before);
    fs::write(repo.home.join("A.proof"), "old operation ended").unwrap();
    assert!(repo.run(&["apply"], 1).to_string().contains("E_REPLAN"));
    assert!(!repo.home.join("B").exists());
    repo.run(&["apply"], 1);
    assert_ne!(fs::read_to_string(repo.home.join("B")).unwrap(), op);
    assert_eq!(fs::read_to_string(a).unwrap(), op);
}

#[test]
fn partial_store_run_repairs_the_lost_reply_and_writes_only_the_missing_key() {
    let repo = Repo::new(
        r#"
[[stores]]
name='pref'
store='fixture'
[stores.params]
path='${home}/dispatch'
[stores.values]
a={type='string',value='blue'}
b={type='string',value='blue'}
c={type='string',value='blue'}
"#,
    );
    repo.lua("fixture",r#"local function log(p) return situ.fs.exists(p) and situ.json.decode(situ.fs.read(p)) or {} end
return situ.store({
 claims={{kind='file',param='path'}},capabilities={read=true,apply=true,stage='files',concurrency='atomic'},
 read_batch=function(req)
  local i=req.items[1];local entry=log(req.params.path)[i.key]
  return {items={{key=i.key,value=entry and entry.value or situ.json.decode('null'),op_id=i.op_id,outcome=entry and entry.op_id==i.op_id and 'committed' or 'unknown'}}}
 end,
 apply_batch=function(req)
  local i=req.items[1];local writes=log(req.params.path);assert(not writes[i.key], 'duplicate dispatch')
  local n=0;for _ in pairs(writes) do n=n+1 end
  writes[i.key]={value=i.value,op_id=i.op_id};situ.fs.write_atomic(req.params.path,situ.json.encode(writes))
  if n==1 then error('second reply lost') end
  return {items={{key=i.key,op_id=i.op_id,outcome='committed'}}}
 end})"#);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    let writes = || -> Value {
        serde_json::from_slice(&fs::read(repo.home.join("dispatch")).unwrap()).unwrap()
    };
    let before = writes();
    assert_eq!(before.as_object().unwrap().len(), 2);
    repo.run(&["apply"], 0);
    let after = writes();
    for key in ["a", "b", "c"] {
        assert_eq!(after[key]["value"]["value"], "blue");
        if !before[key].is_null() {
            assert_eq!(before[key], after[key]);
        }
    }
    let ledger = repo.ledger();
    let atoms = ledger["stores"].as_object().unwrap();
    assert_eq!(atoms.len(), 3);
    assert!(
        atoms
            .values()
            .all(|s| s["base"].is_string() && s["intent"].is_null())
    );
}

#[test]
fn best_effort_is_not_a_lock_for_a_shared_file_store() {
    let repo = Repo::new(
        "[[stores]]\nname='prefs'\nstore='fixture'\n[stores.params]\npath='${home}/shared'\n[stores.values]\nx={type='bool',value=true}",
    );
    repo.lua("fixture", "return situ.store({claims={{kind='file',param='path'}},capabilities={read=true,apply=true,stage='files',concurrency='best_effort'}})");
    repo.run(&["trust"], 0);
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_STORE_CONCURRENCY")
    );
    assert!(!repo.home.join("shared").exists());
    assert!(!repo.state.join("situ/repos/live-test.json").exists());
}

#[test]
fn cleanup_policy_is_bound_to_approval_before_reservation() {
    for decl in [
        r#"[[stores]]
name='pref'
store='macos-defaults'
[stores.params]
domain='test.situ'
[stores.values]
color={type='string',value='confidential-value'}"#,
        r#"[[effects]]
name='notice'
effector='fixture'
[effects.params]
path='${home}/notice'
secret='confidential-value'"#,
    ] {
        let repo = Repo::new(decl);
        repo.lua("fixture",r#"return situ.effector({claims={{kind='file',param='path'}},inspect=function(req)return {status='pending'}end})"#);
        repo.run(&["trust"], 0);
        let plan = repo.run(&["plan"], 0);
        assert!(!plan.to_string().contains("confidential-value"));
        let manifest = repo.root.join("unit/unit.toml");
        fs::write(
            &manifest,
            fs::read_to_string(&manifest)
                .unwrap()
                .replace("name='pref'", "name='pref'\non_remove='prune'")
                .replace("name='notice'", "name='notice'\non_remove='prune'"),
        )
        .unwrap();
        assert_ne!(repo.run(&["plan"], 0)["plan_digest"], plan["plan_digest"]);
        let before = fs::read(repo.state.join("situ/repos/live-test.json")).ok();
        repo.run(
            &[
                "apply",
                "--expect-plan",
                plan["plan_digest"].as_str().unwrap(),
            ],
            3,
        );
        assert_eq!(
            fs::read(repo.state.join("situ/repos/live-test.json")).ok(),
            before
        );
        assert_eq!(fs::read_dir(&repo.home).unwrap().count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn exec_rechecks_the_target_after_a_durable_synchronous_reply() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new(
        r#"[[effects]]
name='run'
effector='exec'
[effects.params]
check=['./fixture','check','${home}/ready']
apply=['./fixture','apply','${home}/runs']
claims=[{kind='file',target='${home}/runs'}]
synchronous=true
"#,
    );
    let script = repo.root.join("unit/fixture");
    let source = "#!/bin/sh\nif [ \"$1\" = check ]; then [ -f \"$2\" ] || exit 2; else printf x >> \"$2\"; fi\n";
    fs::write(&script, source).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    repo.external(&["trust"], 0);
    fs::write(&script, format!("{source}# changed\n")).unwrap();
    assert!(
        repo.external(&["apply"], 3)
            .to_string()
            .contains("E_UNTRUSTED_REPO")
    );
    assert!(!repo.home.join("runs").exists());
    repo.external(&["trust"], 0);
    assert!(
        repo.external(&["apply"], 1)
            .to_string()
            .contains("E_EFFECT_NOT_CONVERGED")
    );
    let ledger = repo.ledger();
    let s = &ledger["runtime"]["app/effect/run"];
    assert_eq!(s["state"], "verifying");
    assert_eq!(s["settled"], true);
    fs::write(repo.home.join("ready"), "ready").unwrap();
    repo.external(&["apply"], 0);
    assert_eq!(
        repo.ledger()["runtime"]["app/effect/run"]["state"],
        "converged"
    );
    assert_eq!(fs::read(repo.home.join("runs")).unwrap(), b"x");
}

#[cfg(unix)]
#[test]
fn killing_apply_after_dispatch_does_not_replay_an_unknown_effect() {
    use std::{
        os::unix::fs::PermissionsExt,
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };
    let repo = Repo::new(
        r#"[[effects]]
name='run'
effector='exec'
[effects.params]
check=['./fixture','check']
apply=['./fixture','apply','${home}/runs','${home}/release']
claims=[{kind='file',target='${home}/runs'}]
synchronous=true
"#,
    );
    let script = repo.root.join("unit/fixture");
    // Signal dispatch by publishing one byte. Do not return a completion receipt
    // until released. Bound the helper's life even if the test process exits.
    fs::write(&script, "#!/bin/sh\n[ \"$1\" != check ] || exit 2\nprintf x >> \"$2\" || exit 1\ni=0\nwhile [ ! -e \"$3\" ] && [ \"$i\" -lt 200 ]; do sleep 0.05; i=$((i+1)); done\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    repo.external(&["trust"], 0);
    let mut child = repo
        .external_command()
        .arg("apply")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let runs = repo.home.join("runs");
    let deadline = Instant::now() + Duration::from_secs(8);
    while fs::read(&runs).ok().as_deref() != Some(b"x") && Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("apply exited before dispatch: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    let status = child.wait().unwrap();
    fs::write(repo.home.join("release"), b"release").unwrap();
    assert!(!status.success());
    assert_eq!(fs::read(&runs).unwrap(), b"x");
    let before = repo.ledger();
    assert_eq!(before["runtime"]["app/effect/run"]["state"], "in_progress");
    assert!(
        repo.external(&["apply"], 3)
            .to_string()
            .contains("E_EFFECT_OUTCOME_UNKNOWN")
    );
    assert_eq!(repo.ledger(), before);
    assert_eq!(fs::read(runs).unwrap(), b"x");
}

#[cfg(unix)]
#[test]
fn exec_cannot_claim_keyed_recovery_even_if_synchronous() {
    let repo = Repo::new(
        r#"[[effects]]
name='run'
effector='exec'
unknown_recovery='dedup_op_id'
[effects.params]
check=['/usr/bin/touch','${home}/probed']
apply=['/usr/bin/touch','${home}/ran']
claims=[{kind='file',target='${home}/ran'}]
synchronous=true
"#,
    );
    repo.external(&["trust"], 0);
    assert!(
        repo.external(&["apply"], 3)
            .to_string()
            .contains("E_RECOVERY_POLICY")
    );
    assert!(!repo.home.join("ran").exists() && !repo.home.join("probed").exists());
}

#[test]
fn probe_recovery_uses_target_and_previous_dispatch_evidence_independently() {
    let repo = Repo::new(
        r#"[[effects]]
name='work'
effector='worker'
[effects.params]
path='${home}/attempt'
"#,
    );
    repo.lua("worker",r#"return situ.effector({
 claims={{kind='file',param='path'}},
 inspect=function(req)
   local p=req.params.path..'.observation'
   if not situ.fs.exists(p) then return {status='pending'} end
   return situ.json.decode(situ.fs.read(p))
 end,
 apply=function(req) situ.fs.write_atomic(req.params.path,req.attempt_id);error('interrupted') end})"#);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    let before = repo.ledger();
    for (target, prev, expected, code) in [
        ("pending", "unknown", "E_EFFECT_OUTCOME_UNKNOWN", 3),
        ("ok", "unknown", "E_EFFECT_OUTCOME_UNKNOWN", 3),
        ("skipped", "settled", "E_EFFECT_OUTCOME_UNKNOWN", 3),
        ("blocked", "not_committed", "E_EFFECT_OUTCOME_UNKNOWN", 3),
        ("pending", "in_flight", "activating", 0),
        ("activating", "not_committed", "activating", 0),
        ("pending", "settled", "replan", 0),
        ("ok", "settled", "record", 0),
        ("ok", "not_committed", "record", 0),
        ("pending", "not_committed", "retry", 0),
    ] {
        fs::write(
            repo.home.join("attempt.observation"),
            serde_json::json!({"status":target,"previous_attempt":prev}).to_string(),
        )
        .unwrap();
        assert_eq!(
            repo.run(&["plan"], code)["live"]["jobs"][0]["decision"],
            expected
        );
        assert_eq!(repo.ledger(), before);
    }
    let original = fs::read_to_string(repo.home.join("attempt")).unwrap();
    repo.run(&["apply"], 1);
    let retry = fs::read_to_string(repo.home.join("attempt")).unwrap();
    assert_ne!(retry, original);
    let state = repo.ledger();
    let attempts = state["runtime"]["app/effect/work"]["dispatches"]
        .as_array()
        .unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0]["attempt_id"], retry);
    let p = repo.root.join("unit/unit.toml");
    fs::write(
        &p,
        fs::read_to_string(&p).unwrap().replace(
            "effector='worker'",
            "effector='worker'\naction_version='two'",
        ),
    )
    .unwrap();
    assert_eq!(
        repo.run(&["plan"], 0)["live"]["jobs"][0]["decision"],
        "replan"
    );
    assert!(repo.run(&["apply"], 1).to_string().contains("E_REPLAN"));
    assert!(repo.ledger()["runtime"]["app/effect/work"].is_null());
    assert_eq!(
        fs::read_to_string(repo.home.join("attempt")).unwrap(),
        retry
    );
    repo.run(&["apply"], 1);
    let retry = fs::read_to_string(repo.home.join("attempt")).unwrap();
    fs::write(
        &p,
        fs::read_to_string(&p).unwrap().replace("'two'", "'three'"),
    )
    .unwrap();
    fs::write(
        repo.home.join("attempt.observation"),
        r#"{"status":"pending","previous_attempt":"settled"}"#,
    )
    .unwrap();
    assert!(repo.run(&["apply"], 1).to_string().contains("E_REPLAN"));
    assert!(repo.ledger()["runtime"]["app/effect/work"].is_null());
    assert_eq!(
        fs::read_to_string(repo.home.join("attempt")).unwrap(),
        retry
    );
}

#[test]
fn explicit_deferred_probe_needs_a_named_planned_predecessor_and_is_rechecked() {
    let repo = Repo::new(EFFECTS);
    repo.lua("testeffect",r#"return situ.effector({
 describe=function(req)
   local claims={{kind='file',param='path'}}
   if req.params.path:match('/second$') and situ.fs.exists(req.home..'/first') and situ.fs.exists(req.home..'/expand') then
     claims[2]={kind='file',target=req.home..'/extra'}
   end
   return {claims=claims}
 end,
 inspect=function(req)
   if situ.fs.exists(req.params.path) then return {status='ok'} end
   if req.params.path:match('/second$') and (not situ.fs.exists(req.home..'/first') or situ.fs.exists(req.home..'/stale')) then
     local name='first'
     if situ.fs.exists(req.home..'/invalid') then name='missing' end
     return {status='deferred',after=name,evidence={marker='restore'}}
   end
   if req.params.path:match('/second$') and situ.fs.exists(req.home..'/block') then return {status='blocked'} end
   return {status='pending'}
 end,
 apply=function(req) situ.fs.write_atomic(req.params.path,'applied');return {committed=true,settled=true} end})"#);
    repo.run(&["trust"], 0);
    fs::write(repo.home.join("invalid"), "").unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_DEFERRED_PRECONDITION")
    );
    assert!(!repo.home.join("first").exists());
    fs::remove_file(repo.home.join("invalid")).unwrap();
    fs::write(repo.home.join("block"), "").unwrap();
    assert_eq!(
        repo.run(&["plan"], 0)["live"]["jobs"][1]["decision"],
        "deferred"
    );
    repo.run(&["apply"], 1);
    assert!(repo.home.join("first").exists() && !repo.home.join("second").exists());
    fs::remove_file(repo.home.join("first")).unwrap();
    fs::remove_file(repo.home.join("block")).unwrap();
    fs::write(repo.home.join("expand"), "").unwrap();
    assert!(
        repo.run(&["apply"], 1)
            .to_string()
            .contains("E_PLAN_CHANGED")
    );
    assert!(!repo.home.join("second").exists());
    fs::remove_file(repo.home.join("expand")).unwrap();
    fs::write(repo.home.join("stale"), "").unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_DEFERRED_PRECONDITION")
    );
    fs::remove_file(repo.home.join("stale")).unwrap();
    fs::remove_file(repo.home.join("first")).unwrap();
    repo.run(&["apply"], 0);
    assert!(repo.home.join("second").exists());
}

#[test]
fn absent_service_definition_must_be_in_the_same_approved_file_stage() {
    let repo = Repo::new(
        r#"[[resources]]
type='file'
target='${home}/definition'
content='fixture'
[[effects]]
name='start'
effector='fixture'
[effects.params]
path='${home}/receipt'
"#,
    );
    repo.lua("fixture",r#"return situ.effector({claims={{kind='file',param='path'}},
inspect=function(req)
  local after=req.home..'/definition'
  if situ.fs.exists(req.home..'/unmanaged') then after=req.home..'/other' end
  if not situ.fs.exists(after) then return {status='deferred',after=after,evidence={definition=after}} end
  return {status=situ.fs.exists(req.params.path) and 'ok' or 'pending'}
end,apply=function(req)situ.fs.write_atomic(req.params.path,'started');return {committed=true,settled=true}end})"#);
    repo.run(&["trust"], 0);
    fs::write(repo.home.join("unmanaged"), "").unwrap();
    assert!(
        repo.run(&["apply"], 3)
            .to_string()
            .contains("E_DEFERRED_PRECONDITION")
    );
    assert!(!repo.home.join("definition").exists());
    fs::remove_file(repo.home.join("unmanaged")).unwrap();
    let plan = repo.run(&["plan"], 0);
    assert_eq!(plan["live"]["jobs"][0]["decision"], "deferred");
    repo.run(
        &[
            "apply",
            "--expect-plan",
            plan["plan_digest"].as_str().unwrap(),
        ],
        0,
    );
    assert_eq!(fs::read(repo.home.join("receipt")).unwrap(), b"started");
}
#[test]
fn shared_projection_matches_postwrite_evidence() {
    let repo = Repo::new(
        r#"[[resources]]
type='patch'
format='toml'
target='${home}/config'
lock_strategy={file='${home}/app.lock'}
[resources.set]
zoom=5
[[effects]]
name='notice'
effector='fixture'
watch=['${home}/config']
mode='on_input_change'
[effects.params]
path='${home}/log'
"#,
    );
    repo.lua("fixture",r#"return situ.effector({claims={{kind='file',param='path'}},inspect=function(req)return {status='ok'}end,apply=function(req) situ.fs.write_atomic(req.params.path,req.attempt_id);return {committed=true,settled=true}end})"#);
    fs::write(repo.home.join("app.lock"), "").unwrap();
    fs::write(repo.home.join("config"), "unmanaged=1\n").unwrap();
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    let op = fs::read(repo.home.join("log")).unwrap();
    let config = repo.home.join("config");
    let text = fs::read_to_string(&config).unwrap();
    assert!(text.contains("zoom"));
    fs::write(&config, text.replace("unmanaged=1", "unmanaged=2")).unwrap();
    repo.run(&["apply"], 0);
    assert_eq!(fs::read(repo.home.join("log")).unwrap(), op);
}
#[test]
fn machine_registry_hive_is_rejected_without_creating_state() {
    let repo = Repo::new(
        r#"[[stores]]
name='prefs'
store='win-reg'
[stores.params]
path='HKLM\SOFTWARE\SituFixture'
[stores.values]
answer={type='reg_dword',value=42}
"#,
    );
    let plan = repo.run(&["plan"], 3);
    assert!(plan.to_string().contains("E_STORE_PATH"), "{plan}");
    assert!(!repo.state.exists());
}

#[test]
fn stuck_cleanup_intent_can_be_confirmed_and_cleared() {
    let repo = Repo::new(
        r#"[[effects]]
name='svc'
effector='fixture'
on_remove='prune'
[effects.params]
path='${home}/svc'
"#,
    );
    repo.lua(
        "fixture",
        r#"return situ.effector({
  claims={{kind='file',param='path'}},
  inspect=function(req) return {status=situ.fs.exists(req.params.path) and 'ok' or 'pending'} end,
  apply=function(req) situ.fs.write_atomic(req.params.path,'running'); return {committed=true,settled=true} end,
  cleanup=function(req) error('cleanup reply lost') end
})"#,
    );
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    // Remove effect so apply triggers cleanup, which fails after recording cleanup_intents.
    fs::write(repo.root.join("unit/unit.toml"), "[unit]\nname='app'\n").unwrap();
    repo.run(&["apply"], 1);
    assert!(
        repo.ledger()["cleanup_intents"]["app/effect/svc"].is_string(),
        "{}",
        repo.ledger()
    );
    let blocked = repo.run(&["plan"], 3);
    let item = blocked["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["code"] == "E_CLEANUP_OUTCOME_UNKNOWN")
        .expect("expected E_CLEANUP_OUTCOME_UNKNOWN");
    let intent_digest = item["intent_digest"].as_str().unwrap();
    assert!(
        item["resolutions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "settled"),
        "{item}"
    );
    repo.run(
        &[
            "confirm",
            "app/effect/svc",
            "--outcome",
            "settled",
            "--expect-intent",
            intent_digest,
        ],
        0,
    );
    repo.run(&["apply"], 0);
    let ledger = repo.ledger();
    assert!(ledger["cleanup_intents"].as_object().unwrap().is_empty());
    assert!(ledger["plugin_claims"].as_object().unwrap().is_empty());
}

#[test]
fn removing_service_and_definition_file_runs_effect_cleanup_before_deleting_file() {
    let repo = Repo::new(
        r#"[[resources]]
type='file'
content='unit-definition'
target='${home}/unit.def'
on_remove='prune'
[[effects]]
name='svc'
effector='fixture'
on_remove='prune'
[effects.params]
path='${home}/svc.state'
"#,
    );
    repo.lua(
        "fixture",
        r#"return situ.effector({
  claims={{kind='file',param='path'}},
  inspect=function(req)
    local def = req.home .. '/unit.def'
    if not situ.fs.exists(def) then return {status='deferred', after=def, evidence={missing=def}} end
    return {status=situ.fs.exists(req.params.path) and 'ok' or 'pending'}
  end,
  apply=function(req)
    assert(situ.fs.exists(req.home .. '/unit.def'), 'unit.def missing on apply')
    situ.fs.write_atomic(req.params.path, 'active')
    return {committed=true, settled=true}
  end,
  cleanup=function(req)
    assert(situ.fs.exists(req.home .. '/unit.def'), 'unit.def deleted before cleanup!')
    situ.fs.rm(req.params.path)
    return {committed=true, settled=true}
  end
})"#,
    );
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    assert!(repo.home.join("unit.def").exists());
    assert!(repo.home.join("svc.state").exists());
    fs::write(repo.root.join("unit/unit.toml"), "[unit]\nname='app'\n").unwrap();
    repo.run(&["apply"], 0);
    assert!(!repo.home.join("unit.def").exists());
    assert!(!repo.home.join("svc.state").exists());
}

#[cfg(unix)]
#[test]
fn external_stdio_plugin_persists_streamed_checkpoint_and_batches_native_store() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new(
        r#"[[effects]]
name='step'
effector='streamer'
[effects.params]
path='${home}/out'
"#,
    );
    fs::write(
        repo.root.join("situ.toml"),
        "repo_id='live-test'\n[external_plugins.streamer]\nexecutable='streamer.sh'\n[units]\napp='unit'\n",
    )
    .unwrap();
    let plugin = repo.root.join("streamer.sh");
    fs::write(
        &plugin,
        r#"#!/bin/sh
IFS= read -r line || exit 1
case "$line" in
 *'"method":"describe"'*) printf '%s\n' '{"claims":[{"kind":"file","param":"path"}]}' ;;
 *'"method":"inspect"'*) printf '%s\n' '{"status":"pending"}' ;;
 *'"method":"apply"'*)
   printf '%s\n' '{"checkpoint":{"step":"halfway"}}'
   exit 1
   ;;
 *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o700)).unwrap();
    repo.external(&["trust"], 0);
    repo.external(&["apply"], 1);
    let state = &repo.ledger()["runtime"]["app/effect/step"];
    assert_eq!(state["state"], "in_progress");
    assert_eq!(state["dispatches"][0]["receipt"]["step"], "halfway");

    // Multi-key built-in store batch apply & pull-diff without false redaction.
    let multi = Repo::new(
        r#"[[stores]]
name='prefs'
store='macos-defaults'
direction='two_way'
[stores.params]
domain='test.batch'
[stores.values]
a={type='string',value='one'}
b={type='int',value=2}
"#,
    );
    multi.run(&["apply"], 0);
    assert_eq!(multi.ledger()["stores"].as_object().unwrap().len(), 2);
    // Non-sensitive store atom should not be falsely redacted in pull-diff.
    for entry in fs::read_dir(&multi.home).unwrap() {
        let p = entry.unwrap().path();
        let mut obs: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        if obs["value"]["value"] == "one" {
            obs["value"]["value"] = "two".into();
            fs::write(&p, serde_json::to_vec(&obs).unwrap()).unwrap();
        }
    }
    let preview = multi.run(&["pull-diff", "--only-drift"], 0);
    assert_ne!(preview["atoms"][0]["local"], "[redacted]", "{preview}");
    let with_diff = multi.run(&["pull-diff", "--only-drift", "--diff"], 0);
    assert_eq!(with_diff["diffs"][0]["local_value"]["value"], "two");
}

#[test]
fn store_shorthand_literals_round_trip_through_apply_and_pull() {
    let repo = Repo::new(
        r#"[[stores]]
name='prefs'
store='macos-defaults'
direction='two_way'
[stores.params]
domain='test.shorthand'
[stores.values]
theme = "light" # keep comment
count = 3
enabled = true
fonts = ["MapleMono"]
[stores.constraints.count]
minimum = 0
maximum = 5
"#,
    );
    repo.run(&["apply"], 0);
    repo.run(&["status"], 0);

    for entry in fs::read_dir(&repo.home).unwrap() {
        let p = entry.unwrap().path();
        let mut obs: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        if obs["value"]["value"] == "light" {
            obs["value"]["value"] = "dark".into();
            fs::write(&p, serde_json::to_vec(&obs).unwrap()).unwrap();
        } else if obs["value"]["value"] == 3 {
            obs["value"]["value"] = 4.into();
            fs::write(&p, serde_json::to_vec(&obs).unwrap()).unwrap();
        }
    }

    let preview = repo.run(&["pull-diff", "--only-drift", "--diff"], 0);
    let digest = preview["plan_digest"].as_str().unwrap();
    repo.run(&["pull", "--only-drift", "--expect-plan", digest], 0);
    let manifest = fs::read_to_string(repo.root.join("unit/unit.toml")).unwrap();
    assert!(
        manifest.contains("theme = \"dark\" # keep comment"),
        "{manifest}"
    );
    assert!(manifest.contains("count = 4"), "{manifest}");
    assert!(!manifest.contains("type ="), "{manifest}");
    repo.run(&["status"], 0);
}

#[test]
fn lua_store_discover_pulls_new_keys_respects_pending_and_prevents_resurrection() {
    let repo = Repo::new(
        r#"[[stores]]
name='providers'
store='demo'
direction='two_way'
pull_new_keys='discover'
[stores.params]
file='${home}/providers.json'
lock='${home}/providers.json.lock'
[stores.values]
codex = true
"#,
    );
    repo.lua(
        "demo",
        r#"
local function read_doc(path)
  if not situ.fs.exists(path) then return { providers = {}, pending = false } end
  return situ.json.decode(situ.fs.read(path))
end
return situ.store({
  params_schema = {
    type = 'object',
    properties = { file = { type = 'string' }, lock = { type = 'string' } },
    required = { 'file', 'lock' },
    additionalProperties = false,
  },
  claims = {
    { kind = 'file', param = 'file' },
    { kind = 'file', param = 'lock' },
  },
  capabilities = {
    read = true,
    apply = true,
    unset = false,
    pull = true,
    discover = true,
    batch = false,
    stage = 'stores',
    concurrency = 'atomic',
  },
  watch_targets = function(req)
    return { { kind = 'file', path = req.params.file } }
  end,
  read_batch = function(req)
    local doc = read_doc(req.params.file)
    local act = doc.pending and 'pending_activation' or 'active'
    local out = {}
    for _, item in ipairs(req.items) do
      local v = doc.providers[item.key]
      if v == nil then
        table.insert(out, { key = item.key, value = situ.json.decode('null'), activation = act })
      else
        table.insert(out, { key = item.key, value = situ.typed('bool', v), activation = act })
      end
    end
    return { items = out, warnings = situ.empty_array() }
  end,
  apply_batch = function(req)
    local out = {}
    situ.fs.with_lock(req.params.lock, { create = true }, function()
      local doc = read_doc(req.params.file)
      for _, item in ipairs(req.items) do
        doc.providers[item.key] = item.value.value
        table.insert(out, {
          key = item.key,
          op_id = item.op_id,
          outcome = 'committed',
          activation = 'active',
        })
      end
      situ.fs.write_atomic(req.params.file, situ.json.encode(doc))
    end)
    return { items = out, warnings = situ.empty_array() }
  end,
  discover = function(req)
    local doc = read_doc(req.params.file)
    local act = doc.pending and 'pending_activation' or 'active'
    local keys = {}
    for k in pairs(doc.providers) do table.insert(keys, k) end
    table.sort(keys)
    local out = {}
    for _, k in ipairs(keys) do
      table.insert(out, { key = k, value = situ.typed('bool', doc.providers[k]), activation = act })
    end
    return { items = out, warnings = situ.empty_array() }
  end,
})
"#,
    );

    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    assert!(repo.home.join("providers.json.lock").is_file());
    repo.run(&["status"], 0);

    // Local app toggles codex and adds antigravity while pending activation: pull must block.
    fs::write(
        repo.home.join("providers.json"),
        r#"{"providers":{"codex":false,"antigravity":true},"pending":true}"#,
    )
    .unwrap();
    let blocked = repo.run(&["pull-diff", "--only-drift"], 3);
    assert!(
        blocked["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["code"] == "E_PENDING_ACTIVATION"),
        "{blocked}"
    );

    // Once active, watch --pull-drift pulls both modified and newly discovered keys.
    fs::write(
        repo.home.join("providers.json"),
        r#"{"providers":{"codex":false,"antigravity":true},"pending":false}"#,
    )
    .unwrap();
    repo.run(
        &["watch", "--pull-drift", "--once", "--json-events", "app"],
        0,
    );
    let manifest = fs::read_to_string(repo.root.join("unit/unit.toml")).unwrap();
    assert!(manifest.contains("codex = false"), "{manifest}");
    assert!(manifest.contains("antigravity = true"), "{manifest}");
    repo.run(&["status"], 0);

    // Removing antigravity from unit.toml and applying abandons it with a retired tombstone.
    let without_ag = manifest
        .lines()
        .filter(|l| !l.starts_with("antigravity"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(repo.root.join("unit/unit.toml"), &without_ag).unwrap();
    repo.run(&["apply"], 0);

    // While antigravity remains locally, discover must NOT resurrect it.
    let preview = repo.run(&["pull-diff", "--only-drift"], 0);
    assert!(preview["atoms"].as_array().unwrap().is_empty(), "{preview}");

    // Once antigravity disappears locally and a new key copilot appears, pulling cleans up the tombstone.
    fs::write(
        repo.home.join("providers.json"),
        r#"{"providers":{"codex":false,"copilot":true},"pending":false}"#,
    )
    .unwrap();
    repo.run(&["pull", "--only-drift"], 0);
    let manifest = fs::read_to_string(repo.root.join("unit/unit.toml")).unwrap();
    assert!(manifest.contains("copilot = true"), "{manifest}");
    assert!(!manifest.contains("antigravity"), "{manifest}");

    // If antigravity appears again later as a brand-new provider, it can now be discovered.
    fs::write(
        repo.home.join("providers.json"),
        r#"{"providers":{"codex":false,"copilot":true,"antigravity":false},"pending":false}"#,
    )
    .unwrap();
    let sync_preview = repo.run(&["sync", "--plan", "--diff"], 0);
    let digest = sync_preview["plan_digest"].as_str().unwrap();
    repo.run(&["sync", "--expect-plan", digest], 0);
    let manifest = fs::read_to_string(repo.root.join("unit/unit.toml")).unwrap();
    assert!(manifest.contains("antigravity = false"), "{manifest}");
    repo.run(&["status"], 0);
}

#[test]
fn lua_store_batch_groups_apply_and_surfaces_structured_error_codes() {
    let repo = Repo::new(
        r#"[[stores]]
name='batched'
store='batched'
direction='two_way'
[stores.params]
file='${home}/store.json'
log='${home}/calls.txt'
[stores.values]
a = true
b = false
c = true
"#,
    );
    repo.lua(
        "batched",
        r#"
local function read_doc(path)
  if not situ.fs.exists(path) then return {} end
  local ok, doc = pcall(situ.json.decode, situ.fs.read(path))
  if not ok or type(doc) ~= 'table' then error('E_STORE_READ: corrupt json') end
  return doc
end
return situ.store({
  params_schema = {
    type = 'object',
    properties = { file = { type = 'string' }, log = { type = 'string' } },
    required = { 'file', 'log' },
    additionalProperties = false,
  },
  claims = {
    { kind = 'file', param = 'file' },
    { kind = 'file', param = 'log' },
  },
  capabilities = {
    read = true,
    apply = true,
    unset = false,
    pull = true,
    batch = true,
    stage = 'stores',
    concurrency = 'atomic',
  },
  read_batch = function(req)
    local doc = read_doc(req.params.file)
    local out = {}
    for _, item in ipairs(req.items) do
      local v = doc[item.key]
      if v == nil then
        table.insert(out, { key = item.key, value = situ.json.decode('null') })
      else
        table.insert(out, { key = item.key, value = situ.typed('bool', v) })
      end
    end
    return { items = out, warnings = situ.empty_array() }
  end,
  apply_batch = function(req)
    local doc = read_doc(req.params.file)
    local prev = situ.fs.exists(req.params.log) and situ.fs.read(req.params.log) or ''
    situ.fs.write_atomic(req.params.log, prev .. tostring(#req.items) .. '\n')
    local out = {}
    for _, item in ipairs(req.items) do
      doc[item.key] = item.value.value
      table.insert(out, { key = item.key, op_id = item.op_id, outcome = 'committed', activation = 'active' })
    end
    situ.fs.write_atomic(req.params.file, situ.json.encode(doc))
    return { items = out, warnings = situ.empty_array() }
  end,
})
"#,
    );
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 0);
    assert_eq!(
        fs::read_to_string(repo.home.join("calls.txt")).unwrap(),
        "3\n"
    );
    repo.run(&["status"], 0);

    // Corrupting the backing store must surface E_STORE_READ rather than generic E_PLUGIN_CALL.
    fs::write(repo.home.join("store.json"), "{broken").unwrap();
    let blocked = repo.run(&["plan"], 3);
    assert!(
        blocked["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["code"] == "E_STORE_READ"),
        "{blocked}"
    );
}
