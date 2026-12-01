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
    fn external(&self, args: &[&str], expected: i32) -> Value {
        let o = Command::new(env!("CARGO_BIN_EXE_situ"))
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .args(["--repo"])
            .arg(&self.root)
            .arg("--state-dir")
            .arg(&self.state)
            .args(["--json"])
            .args(args)
            .output()
            .unwrap();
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
    fs::write(&manifest, text.replace("red", "blue")).unwrap();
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
    fs::write(&manifest, text.replace("red", "green")).unwrap();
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
    assert!(
        repo.external(&["status"], 0)
            .to_string()
            .contains("W_EFFECT_ACTION_CHANGED")
    );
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
    repo.lua("queue",r#"return situ.effector({
 unknown_recovery='dedup_op_id',claims={{kind='file',param='path'}},
 inspect=function(req)
   if situ.fs.exists(req.params.path..'.settled') then return {status='ok',previous_attempt='settled'} end
   if situ.fs.exists(req.params.path..'.accepted') then return {status='activating',previous_attempt='in_flight'} end
   return {status='pending',previous_attempt='unknown'}
 end,
 apply=function(req)
   if not situ.fs.exists(req.params.path) then situ.fs.write_atomic(req.params.path,req.attempt_id);error('connection closed') end
   assert(situ.fs.read(req.params.path)==req.attempt_id)
   return {committed=true,settled=false,receipt={queued=true}}
 end})"#);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    let key = fs::read_to_string(repo.home.join("queue")).unwrap();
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
"#,
    );
    repo.lua("work",r#"return situ.effector({
 unknown_recovery='overlap_safe',claims={{kind='file',param='path'}},
 inspect=function(req)
   if situ.fs.exists(req.params.path..'.finished') then return {status='ok',previous_attempt='settled'} end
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
    fs::write(repo.home.join("worklog.finished"), "all done").unwrap();
    repo.run(&["apply"], 0);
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
    let plugin = r#"return situ.effector({claims={{kind='file',param='path'}}, inspect=function(req) if situ.fs.exists(req.params.path) then return {status='ok'} end return {status='pending'} end, apply=function(req) situ.state.checkpoint({phase='started'});situ.fs.write_atomic(req.params.path,'written'); error('reply unavailable') end})"#;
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
fn committed_store_repairs_from_the_original_operation_receipt() {
    let repo = Repo::new(
        r#"
[[stores]]
name='pref'
store='fixture'
[stores.params]
path='${home}/dispatch'
[stores.values]
color={type='string',value='blue'}
"#,
    );
    repo.lua("fixture",r#"return situ.store({
 claims={{kind='file',param='path'}},capabilities={read=true,apply=true,stage='files',concurrency='atomic'},
 read_batch=function(req)
  local i=req.items[1];local present=situ.fs.exists(req.params.path)
  return {items={{key=i.key,value=present and {type='string',value='blue'} or situ.json.decode("null"),activation='active',op_id=i.op_id,outcome=present and i.op_id==situ.fs.read(req.params.path) and 'committed' or 'unknown'}}}
 end,
 apply_batch=function(req) assert(not situ.fs.exists(req.params.path));situ.fs.write_atomic(req.params.path,req.items[1].op_id);error('lost') end})"#);
    repo.run(&["trust"], 0);
    repo.run(&["apply"], 1);
    let op = fs::read_to_string(repo.home.join("dispatch")).unwrap();
    repo.run(&["apply"], 0);
    let s = repo.ledger();
    let state = s["stores"].as_object().unwrap().values().next().unwrap();
    assert!(state["base"].is_string() && state["intent"].is_null());
    assert_eq!(fs::read_to_string(repo.home.join("dispatch")).unwrap(), op);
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
