use super::*;
use std::collections::HashMap;
fn anchor(s: &Service<'_>) -> Result<()> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| s.home.join(".config"));
    ensure!(
        config.is_absolute()
            && s.name.ends_with(".service")
            && s.path == config.join("systemd/user").join(s.name),
        "E_SERVICE_ANCHOR"
    );
    let body = fs::read_to_string(&s.path)?;
    let mut section = "";
    let mut origin = None;
    let mut continued = false;
    for line in body.lines() {
        let l = line.trim();
        if l.starts_with(['#', ';']) || l.is_empty() {
            continue;
        }
        let prior = continued;
        continued = l.ends_with('\\');
        if prior {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s;
        } else if section == "Unit"
            && let Some((k, v)) = l.split_once('=')
            && k.trim() == "X-Situ-Origin"
        {
            ensure!(
                origin.replace(v.trim()).is_none() && !continued,
                "E_SERVICE_ANCHOR"
            );
        }
    }
    ensure!(origin == Some(s.origin), "E_SERVICE_ANCHOR");
    Ok(())
}
fn ctl(args: &[&str]) -> Result<String> {
    let mut c = Command::new("/usr/bin/systemctl");
    c.args(["--user", "--no-pager", "--no-ask-password"])
        .args(args)
        .env("LC_ALL", "C");
    let o = run(c, 15000)?;
    ensure!(o.status.success(), "E_SERVICE_PROBE");
    Ok(String::from_utf8(o.stdout)?)
}
fn probe(s: &Service<'_>) -> Result<(String, bool)> {
    anchor(s)?;
    let body = ctl(&[
        "show",
        "--property=Id,LoadState,FragmentPath,DropInPaths,ActiveState,NeedDaemonReload",
        s.name,
    ])?;
    let fields = body
        .lines()
        .filter_map(|l| l.split_once('='))
        .collect::<HashMap<_, _>>();
    ensure!(
        fields.get("Id") == Some(&s.name)
            && fields.get("LoadState") == Some(&"loaded")
            && fields.get("DropInPaths") == Some(&"")
            && fields.get("FragmentPath") == s.path.to_str().as_ref(),
        "E_SERVICE_ANCHOR"
    );
    let st = match fields.get("ActiveState").copied() {
        Some("active") => "ok",
        Some("inactive" | "failed") => "pending",
        Some("activating" | "deactivating" | "reloading") => "activating",
        _ => bail!("E_SERVICE_PROBE"),
    };
    let reload = match fields.get("NeedDaemonReload").copied() {
        Some("yes") => true,
        Some("no") => false,
        _ => bail!("E_SERVICE_PROBE"),
    };
    Ok((st.into(), reload))
}
pub(super) fn dispatch(s: &Service<'_>, m: &str) -> Result<V> {
    let (st, reload) = probe(s)?;
    if m == "inspect" {
        return Ok(status(if reload { "pending" } else { &st }));
    }
    ensure!(st != "activating", "E_SERVICE_BUSY");
    if reload {
        ctl(&["daemon-reload"])?;
        ensure!(!probe(s)?.1, "E_SERVICE_PROBE");
    }
    if m == "cleanup" {
        if st != "pending" {
            ctl(&["stop", s.name])?;
        }
    } else if reload || st != "ok" {
        ctl(&[if reload { "restart" } else { "start" }, s.name])?;
    }
    // systemctl without --no-block waits for this manager job. A running service
    // is the desired state, not an unfinished dispatch of the start command.
    Ok(receipt(true))
}
