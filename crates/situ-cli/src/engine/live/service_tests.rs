use super::*;
use clap::Parser;

// Unit-test binary only. No fallback to the host's service manager.
pub(super) fn transport(j: &Job, method: &str, req: &Value) -> R<Value> {
    assert_eq!(req["isolated_home"], true);
    let home = Path::new(req["home"].as_str().unwrap());
    let registered = home.join(&j.plugin);
    let anchor: Value = serde_json::from_slice(&disk(fs::read(&registered), &registered)?).unwrap();
    if req["params"] != anchor {
        return Err(err("E_SERVICE_ANCHOR", &j.dir));
    }
    match method {
        "inspect" => Ok(json!({"status":"ok"})),
        "cleanup" => {
            disk(fs::remove_file(&registered), &registered)?;
            Ok(json!({"committed":true,"settled":true}))
        }
        _ => Err(err("E_PLUGIN_METHOD", &j.dir)),
    }
}

#[test]
fn removed_services_use_original_typed_anchors_at_inspect_and_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    fs::create_dir_all(repo.join("unit")).unwrap();
    fs::create_dir(&home).unwrap();
    fs::write(
        repo.join("situ.toml"),
        "repo_id='service'\n[units]\napp='unit'",
    )
    .unwrap();
    let mut manifest = "[unit]\nname='app'\n".to_owned();
    let services = ["launchd", "win-task", "systemd-user"];
    for plugin in services {
        manifest.push_str(&format!("[[effects]]\nname='{plugin}'\neffector='{plugin}'\non_remove='prune'\n[effects.params]\nname='{plugin}.test'\npath='/public/{plugin}'\n"));
        let mut params =
            json!({"name":format!("{plugin}.test"),"path":format!("/public/{plugin}")});
        if plugin == "launchd" {
            manifest.push_str("program_arguments=['/repo/app','--check']\n");
            params["program_arguments"] = json!(["/repo/app", "--check"]);
        }
        fs::write(home.join(plugin), params.to_string()).unwrap();
    }
    let path = repo.join("unit/unit.toml");
    fs::write(&path, manifest).unwrap();
    let cli = Cli::parse_from([
        "situ",
        "--repo",
        repo.to_str().unwrap(),
        "--home",
        home.to_str().unwrap(),
        "apply",
    ]);
    let apply = || {
        let (report, code) = crate::engine::run(&cli, &cli.command).unwrap();
        assert_eq!(code, 0, "{report}");
    };
    apply();
    fs::write(path, "[unit]\nname='app'\n").unwrap();
    apply();
    for plugin in services {
        assert!(!home.join(plugin).exists());
    }
}
