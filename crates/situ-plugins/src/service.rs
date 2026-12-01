use super::*;
use std::{
    fs,
    path::{Path, PathBuf},
};
#[cfg(target_os = "macos")]
mod launchd;
#[cfg(target_os = "linux")]
mod systemd;
#[cfg(windows)]
mod wintask;

struct Service<'a> {
    name: &'a str,
    #[cfg(not(target_os = "macos"))]
    origin: &'a str,
    #[cfg(not(target_os = "linux"))]
    repo: PathBuf,
    path: PathBuf,
    #[cfg(not(windows))]
    home: PathBuf,
}
impl<'a> Service<'a> {
    fn from_req(r: &'a V) -> Result<Self> {
        let p = &r["params"];
        let name = field(p, "name")?;
        let origin = field(r, "repo_id")?;
        ensure!(identifier(name) && identifier(origin), "E_SERVICE_ID");
        let path = Path::new(field(p, "path")?);
        ensure!(
            path.is_absolute() && fs::symlink_metadata(path)?.is_file(),
            "E_SERVICE_ANCHOR"
        );
        #[cfg(not(target_os = "linux"))]
        let repo = Path::new(field(r, "repo")?).canonicalize()?;
        #[cfg(not(windows))]
        let home = Path::new(field(r, "home")?).canonicalize()?;
        Ok(Self {
            name,
            #[cfg(not(target_os = "macos"))]
            origin,
            #[cfg(not(target_os = "linux"))]
            repo,
            path: path.canonicalize()?,
            #[cfg(not(windows))]
            home,
        })
    }
}
pub(super) fn call(plugin: &str, m: &str, r: &V) -> Result<V> {
    ensure!(
        matches!(m, "apply" | "inspect" | "cleanup"),
        "E_PLUGIN_METHOD"
    );
    let platform = matches!(
        (plugin, std::env::consts::OS),
        ("launchd", "macos") | ("systemd-user", "linux") | ("win-task", "windows")
    );
    ensure!(platform, "E_PLUGIN_PLATFORM");
    if m == "inspect" {
        let path = Path::new(field(&r["params"], "path")?);
        if path.is_absolute()
            && fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(
                json!({"status":"deferred","after":path,"evidence":{"missing_installed_definition":path}}),
            );
        }
    }
    let s = Service::from_req(r)?;
    match plugin {
        #[cfg(target_os = "macos")]
        "launchd" => launchd::dispatch(&s, m, &r["params"]),
        #[cfg(target_os = "linux")]
        "systemd-user" => systemd::dispatch(&s, m),
        #[cfg(windows)]
        "win-task" => wintask::dispatch(&s, m),
        _ => bail!("E_PLUGIN_PLATFORM"),
    }
}
