#![cfg(windows)]
use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn machine_store_plan_defers_only_approved_dword_addresses_without_state() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let unit = repo.join("app");
    let state = tmp.path().join("state");
    fs::create_dir_all(&unit).unwrap();
    fs::write(
        repo.join("situ.toml"),
        "repo_id='machine-plan'\n[units]\napp='app'\n",
    )
    .unwrap();
    for (address, kind, value, allowed) in [
        (r"HKLM\SOFTWARE\SituManagedData", "reg_dword", "42", true),
        (
            r"HKLM\SOFTWARE\NotSituManagedData",
            "reg_dword",
            "42",
            false,
        ),
        (
            r"HKLM\SOFTWARE\SituManagedData",
            "string",
            "'unapproved'",
            false,
        ),
    ] {
        fs::write(unit.join("unit.toml"),format!("[unit]\nname='app'\n[[stores]]\nname='preferences'\nstore='win-reg'\non_remove='abandon'\n[stores.params]\npath='{address}'\n[stores.values]\nanswer={{type='{kind}',value={value}}}\n")).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_situ"))
            .arg("--repo")
            .arg(&repo)
            .arg("--state-dir")
            .arg(&state)
            .args(["plan", "--json"])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        if allowed {
            assert!(output.status.success(), "{report}");
            assert!(report.to_string().contains("needs_elevation_read"));
            assert!(report["plan_digest"].is_string());
        } else {
            assert!(!output.status.success(), "{report}");
            assert!(!report.to_string().contains("check_machine"));
        }
        assert!(!state.exists());
    }
}
