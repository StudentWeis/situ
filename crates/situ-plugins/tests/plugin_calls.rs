use serde_json::{Value, json};
use situ_plugins::call;
use tempfile::tempdir;
#[test]
fn batch_observes_types_preconditions_and_stops_after_drift() {
    let home = tempdir().unwrap();
    let v = json!({"type":"reg_qword","value":18446744073709551615_u64});
    let one = json!({"type":"reg_dword","value":1});
    let mut req = json!({"home":home.path(),"isolated_home":true,"params":{"path":"HKCU\\Software\\Fixture"},"items":[
 {"key":"first","op_id":"a","value":v,"expected":null},
 {"key":"changed","op_id":"b","value":one,"expected":one},
 {"key":"later","op_id":"c","value":one,"expected":null}]});
    let writes = call("win-reg", "apply_batch", &req).unwrap();
    assert_eq!(writes["items"][0]["outcome"], "committed");
    assert_eq!(writes["items"][1]["outcome"], "not_committed");
    assert_eq!(writes["items"][2]["outcome"], "not_committed");
    req["params"]["path"] = json!("HKCU\\SOFTWARE\\FIXTURE");
    req["items"][0]["key"] = json!("FIRST");
    let reads = call("win-reg", "read_batch", &req).unwrap();
    assert_eq!(reads["items"][0]["value"], v);
    assert_eq!(reads["items"][0]["outcome"], "committed");
    assert!(reads["items"][1]["value"].is_null());
    assert!(reads["items"][2]["value"].is_null());
    req["items"] = json!([{"key":"First","op_id":"d","expected":v,"value":null}]);
    assert_eq!(
        call("win-reg", "apply_batch", &req).unwrap()["items"][0]["outcome"],
        "committed"
    );
    let x = call("win-reg", "read_batch", &req).unwrap();
    assert!(x["items"][0]["value"].is_null());
    assert_eq!(x["items"][0]["outcome"], "committed");
}
#[test]
fn machine_store_never_uses_ambient_authority_for_apply() {
    let home = tempdir().unwrap();
    // An empty batch tests dispatch without risking a native write on regression.
    let mut r = json!({"home":home.path(),"isolated_home":false,"params":{"path":"HKLM\\Software\\SituFixture"},"items":[]});
    assert_eq!(
        call("win-reg", "apply_batch", &r).unwrap_err().to_string(),
        "E_ELEVATION_REQUIRED"
    );
    r["isolated_home"] = json!(true);
    r["items"] = json!([{"key":"owned","op_id":"first","expected":null,"value":{"type":"reg_dword","value":42}}]);
    assert_eq!(
        call("win-reg", "apply_batch", &r).unwrap()["items"][0]["outcome"],
        "committed"
    );
    assert_eq!(
        call("win-reg", "read_batch", &r).unwrap()["items"][0]["value"]["value"],
        42
    );
}

#[test]
fn malformed_later_intent_does_not_commit_an_earlier_key() {
    let home = tempdir().unwrap();
    let req = json!({"home":home.path(),"isolated_home":true,"params":{"domain":"test.preferences"},"items":[{"key":"ok","expected":null,"op_id":"first","value":{"type":"bool","value":true}},{"key":"bad","op_id":"second","value":null}]});
    assert!(call("macos-defaults", "apply_batch", &req).is_err());
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}
#[test]
fn isolated_calls_never_reach_host_managers() {
    for plugin in ["launchd", "systemd-user", "win-task", "exec"] {
        let e = call(plugin, "apply", &json!({"isolated_home":true})).unwrap_err();
        assert!(e.to_string().starts_with("E_ISOLATED"));
        assert!(call(plugin, "apply", &Value::Null).is_err());
    }
}
#[cfg(windows)]
#[test]
fn windows_exec_requires_an_explicit_batch_contract() -> anyhow::Result<()> {
    let dir = tempdir()?;
    // Canonicalize to expand 8.3 short temp paths (e.g. RUNNER~1) before batch contract checks.
    let base = dir.path().canonicalize()?;
    let wrapper = base.join("sample wrapper.cmd");
    let marker = base.join("ran.txt");
    std::fs::write(
        &wrapper,
        b"@echo off\r\nif not \"%~1\"==\"two words\" exit /b 4\r\n>ran.txt echo accepted\r\n",
    )?;
    let mut req = json!({"unit_dir":base,"isolated_home":false,"params":{
        "apply":[wrapper,"two words"],"synchronous":true
    }});
    assert_eq!(
        call("exec", "apply", &req).unwrap_err().to_string(),
        "E_EXEC_NATIVE_REQUIRED"
    );
    assert!(!marker.exists());
    req["params"]["batch"] = json!(true);
    req["params"]["apply"][1] = json!("A&B");
    assert_eq!(
        call("exec", "apply", &req).unwrap_err().to_string(),
        "E_EXEC_BATCH_ARG"
    );
    assert!(!marker.exists());
    req["params"]["apply"][1] = json!("two words");
    assert_eq!(call("exec", "apply", &req)?["settled"], true);
    assert_eq!(std::fs::read_to_string(marker)?.trim_end(), "accepted");
    Ok(())
}

#[cfg(unix)]
#[test]
fn exec_probes_change_only_after_the_declared_action() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let home = tempdir().unwrap();
    let program = home.path().join("fixture");
    let marker = home.path().join("literal ; spaces");
    fs::write(&program,b"#!/bin/sh\ncase \"$1\" in\nprobe) test -f \"$2\" || exit 2;;\nwrite) printf '%s' \"$3\" > \"$2\";;\nesac\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let req = json!({"isolated_home":false,"params":{"check":[program,"probe",marker],"apply":[program,"write",marker,"$(not expanded)"],"synchronous":true},"pending_dispatches":[{"attempt_id":"earlier"}]});
    let probe = call("exec", "inspect", &req).unwrap();
    assert_eq!(probe["status"], "pending");
    assert_eq!(probe["previous_attempt"], "unknown");
    assert!(
        call("exec", "apply", &req).unwrap()["settled"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(fs::read(marker).unwrap(), b"$(not expanded)");
    assert_eq!(call("exec", "inspect", &req).unwrap()["status"], "ok");
}
