use super::*;

fn anchor(s: &Service<'_>, p: &V) -> Result<Vec<String>> {
    let installed = s
        .home
        .join("Library/LaunchAgents")
        .join(format!("{}.plist", s.name));
    ensure!(installed == s.path, "E_SERVICE_ANCHOR");
    let plist = plist::Value::from_file(&s.path)?;
    let dict = plist.as_dictionary().context("E_SERVICE_ANCHOR")?;
    ensure!(
        dict.get("Label").and_then(|v| v.as_string()) == Some(s.name),
        "E_SERVICE_ANCHOR"
    );
    let args = dict
        .get("ProgramArguments")
        .and_then(|v| v.as_array())
        .context("E_SERVICE_ANCHOR")?
        .iter()
        .map(|v| {
            v.as_string()
                .filter(|a| !a.contains(['\n', '\r']))
                .map(str::to_owned)
                .context("E_SERVICE_ANCHOR")
        })
        .collect::<Result<Vec<_>>>()?;
    let expected: Vec<String> = serde_json::from_value(p["program_arguments"].clone())?;
    ensure!(
        !args.is_empty()
            && args == expected
            && dict
                .get("Program")
                .is_none_or(|v| v.as_string() == Some(args[0].as_str())),
        "E_SERVICE_ANCHOR"
    );
    let repo_anchor = args.iter().map(Path::new).any(|a| {
        a.is_absolute()
            && a.canonicalize()
                .is_ok_and(|p| p.starts_with(&s.repo) && p.is_file())
    });
    let key_anchor = dict.get("X-Situ-Origin").and_then(|v| v.as_string()) == Some(s.origin);
    let env_anchor = dict
        .get("EnvironmentVariables")
        .and_then(|v| v.as_dictionary())
        .and_then(|env| env.get("SITU_ORIGIN"))
        .and_then(|v| v.as_string())
        == Some(s.origin);
    ensure!(repo_anchor || key_anchor || env_anchor, "E_SERVICE_ANCHOR");
    Ok(args)
}
fn ctl(args: &[&str]) -> Result<Output> {
    let mut c = Command::new("/bin/launchctl");
    c.args(args).env("LC_ALL", "C");
    run(c, 15000)
}
/// Returns `None` if not loaded, `Some(true)` if loaded from `s.path` with matching `argv`,
/// or `Some(false)` if loaded from `s.path` with stale `argv` (needs reload).
fn loaded(s: &Service<'_>, target: &str, argv: &[String]) -> Result<Option<bool>> {
    let o = ctl(&["print", target])?;
    if !o.status.success() {
        let msg = std::str::from_utf8(&o.stderr)?;
        ensure!(
            msg.contains("Could not find service") && msg.contains(s.name),
            "E_SERVICE_PROBE"
        );
        return Ok(None);
    }
    let body = std::str::from_utf8(&o.stdout)?;
    let path = body
        .lines()
        .filter_map(|l| l.strip_prefix("\tpath = "))
        .collect::<Vec<_>>();
    ensure!(
        path == [s.path.to_str().context("E_SERVICE_ANCHOR")?],
        "E_SERVICE_ANCHOR"
    );
    let args = body
        .split_once("\n\targuments = {\n")
        .and_then(|(_, v)| v.split_once("\n\t}"))
        .context("E_SERVICE_ANCHOR")?
        .0
        .lines()
        .map(|l| l.strip_prefix("\t\t").context("E_SERVICE_ANCHOR"))
        .collect::<Result<Vec<_>>>()?;
    Ok(Some(args == argv))
}
pub(super) fn dispatch(s: &Service<'_>, m: &str, r: &V) -> Result<V> {
    let p = &r["params"];
    let args = anchor(s, p)?;
    let domain = format!("gui/{}", rustix::process::getuid().as_raw());
    let target = format!("{domain}/{}", s.name);
    let state = loaded(s, &target, &args)?;
    let input_changed =
        r["input_changed"].as_bool().unwrap_or(false) && r["last_input_hash"].is_string();
    if m == "inspect" {
        let converged = matches!(state, Some(true)) && !input_changed;
        return Ok(status(if converged { "ok" } else { "pending" }));
    }
    if m == "cleanup" {
        if state.is_none() {
            return Ok(receipt(true));
        }
        ensure!(anchor(s, p)? == args, "E_SERVICE_ANCHOR");
        let path = s.path.to_str().context("E_SERVICE_ANCHOR")?;
        let o = ctl(&["bootout", &domain, path])?;
        ensure!(o.status.success(), "E_SERVICE_DISPATCH");
        return Ok(receipt(loaded(s, &target, &args)?.is_none()));
    }
    if matches!(state, Some(true)) && !input_changed {
        return Ok(receipt(true));
    }
    ensure!(anchor(s, p)? == args, "E_SERVICE_ANCHOR");
    let path = s.path.to_str().context("E_SERVICE_ANCHOR")?;
    if state.is_some() {
        let out = ctl(&["bootout", &domain, path])?;
        ensure!(out.status.success(), "E_SERVICE_DISPATCH");
    }
    let o = ctl(&["bootstrap", &domain, path])?;
    ensure!(o.status.success(), "E_SERVICE_DISPATCH");
    Ok(receipt(matches!(loaded(s, &target, &args)?, Some(true))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_plist_must_name_repo_program_and_match_all_arguments() {
        let sandbox = tempfile::tempdir().unwrap();
        let home = sandbox.path().canonicalize().unwrap();
        let repo = home.join("repo");
        let dir = home.join("Library/LaunchAgents");
        fs::create_dir(&repo).unwrap();
        fs::create_dir_all(&dir).unwrap();
        let program = repo.join("fixture");
        fs::write(&program, b"fixture").unwrap();
        let path = dir.join("example.plist");
        let req = json!({"home":home,"repo":repo,"repo_id":"example","params":{"name":"example","path":path,"program_arguments":[program,"--check"]}});
        let mut plist = plist::Dictionary::new();
        plist.insert("Label".into(), plist::Value::String("example".into()));
        plist.insert(
            "ProgramArguments".into(),
            plist::Value::Array(vec![
                plist::Value::String(program.to_str().unwrap().into()),
                plist::Value::String("--check".into()),
            ]),
        );
        plist::Value::Dictionary(plist.clone())
            .to_file_xml(&path)
            .unwrap();
        let s = Service::from_req(&req).unwrap();
        assert!(anchor(&s, &req["params"]).is_ok());
        plist.insert(
            "Program".into(),
            plist::Value::String(home.join("foreign").display().to_string()),
        );
        plist::Value::Dictionary(plist).to_file_xml(&path).unwrap();
        assert_eq!(
            anchor(&s, &req["params"]).unwrap_err().to_string(),
            "E_SERVICE_ANCHOR"
        );
        let other = dir.join("foreign.plist");
        fs::rename(&path, &other).unwrap();
        std::os::unix::fs::symlink(other, &path).unwrap();
        assert!(Service::from_req(&req).is_err());
    }

    #[test]
    fn installed_plist_can_anchor_external_binary_with_origin_marker() {
        let sandbox = tempfile::tempdir().unwrap();
        let home = sandbox.path().canonicalize().unwrap();
        let repo = home.join("repo");
        let dir = home.join("Library/LaunchAgents");
        fs::create_dir(&repo).unwrap();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("brew.plist");
        let req = json!({"home":home,"repo":repo,"repo_id":"dotfiles","params":{"name":"brew","path":path,"program_arguments":["/usr/bin/true","--flag"]}});
        let mut plist = plist::Dictionary::new();
        plist.insert("Label".into(), plist::Value::String("brew".into()));
        plist.insert(
            "ProgramArguments".into(),
            plist::Value::Array(vec![
                plist::Value::String("/usr/bin/true".into()),
                plist::Value::String("--flag".into()),
            ]),
        );
        plist::Value::Dictionary(plist.clone())
            .to_file_xml(&path)
            .unwrap();
        let s = Service::from_req(&req).unwrap();
        assert!(anchor(&s, &req["params"]).is_err());
        plist.insert(
            "X-Situ-Origin".into(),
            plist::Value::String("dotfiles".into()),
        );
        plist::Value::Dictionary(plist).to_file_xml(&path).unwrap();
        assert!(anchor(&s, &req["params"]).is_ok());
    }
}
