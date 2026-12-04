//! Live built-ins. The host authorizes the declaration (including command bytes and claims)
//! before dispatch. Context fields are host-supplied, never copied from untrusted params.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value as V, json};
use std::{
    process::{Command, Output},
    time::Duration,
};

mod service;
mod store;
fn field<'a>(v: &'a V, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .with_context(|| format!("E_PLUGIN_PARAMS: {k}"))
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
fn isolated(r: &V) -> Result<bool> {
    r["isolated_home"]
        .as_bool()
        .context("E_PLUGIN_CONTEXT: isolated_home")
}
fn status(s: &str) -> V {
    json!({"status":s,"previous_attempt":"unknown","warnings":[]})
}
fn receipt(settled: bool) -> V {
    json!({"committed":true,"settled":settled,"receipt":null,"warnings":[]})
}
fn run(c: Command, ms: u64) -> Result<Output> {
    Ok(situ_pal::process::run(c, Duration::from_millis(ms))?)
}
fn describe(plugin: &str, r: &V) -> Result<V> {
    let text = json!({"type":"string","minLength":1});
    let argv = json!({"type":"array","minItems":1,"items":text});
    let (props, required, mut claims) = match plugin {
        "exec" => (
            json!({"check":argv,"apply":argv,"precheck":argv,"timeout_ms":{"type":"integer","minimum":1,"maximum":300000},"synchronous":{"type":"boolean"},"batch":{"type":"boolean"},"claims":{"type":"array","items":{"type":"object"}}}),
            vec!["apply", "claims"],
            r["params"]["claims"]
                .as_array()
                .map(|a| json!(a))
                .unwrap_or_else(|| json!([])),
        ),
        "macos-defaults" => (
            json!({"domain":text}),
            vec!["domain"],
            json!([{"kind":"key","param":"domain"}]),
        ),
        "dconf" | "win-reg" => (
            json!({"path":text}),
            vec!["path"],
            json!([{"kind":"key","param":"path"}]),
        ),
        "launchd" => (
            json!({"path":text,"name":text,"program_arguments":argv}),
            vec!["path", "name", "program_arguments"],
            json!([{"kind":"service","param":"name"}]),
        ),
        "systemd-user" | "win-task" => (
            json!({"path":text,"name":text}),
            vec!["path", "name"],
            json!([{"kind":"service","param":"name"}]),
        ),
        _ => bail!("E_PLUGIN_UNKNOWN"),
    };
    let store = matches!(plugin, "macos-defaults" | "dconf" | "win-reg");
    if store
        && r["isolated_home"] == true
        && let Some(k) = r["key"].as_str()
    {
        claims
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"file","target":store::copy_target(plugin,r,k)?}));
    }
    Ok(
        json!({"kind":if store{"store"}else{"effector"},"params_schema":{"type":"object","properties":props,"required":required,"additionalProperties":false},"claims":claims,"dynamic_paths":true,"capabilities":if store{json!({"read":true,"apply":true,"unset":true,"pull":true,"requires_elevation":plugin=="win-reg"&&r["isolated_home"]!=true&&r["params"]["path"].as_str().is_some_and(|s|s.starts_with("HKLM\\")),"stage":"stores","concurrency":"best_effort"})}else{V::Null},"unknown_recovery":"block"}),
    )
}

pub fn call(plugin: &str, method: &str, request: &V) -> Result<V> {
    if method == "describe" {
        return describe(plugin, request);
    }
    match plugin {
        "exec" => exec(method, request),
        "macos-defaults" | "dconf" | "win-reg" => store::call(plugin, method, request),
        "launchd" | "systemd-user" | "win-task" => {
            ensure!(!isolated(request)?, "E_ISOLATED_HOST_IPC");
            service::call(plugin, method, request)
        }
        _ => bail!("E_PLUGIN_UNKNOWN"),
    }
}

fn exec(method: &str, r: &V) -> Result<V> {
    ensure!(!isolated(r)?, "E_ISOLATED_EXEC");
    let p = &r["params"];
    ensure!(p["elevate"].as_bool() != Some(true), "E_ELEVATION_REQUIRED");
    let ms = match p.get("timeout_ms") {
        None => 30000,
        Some(t) => t
            .as_u64()
            .filter(|n| (1..=300000).contains(n))
            .context("E_PROCESS_TIMEOUT_RANGE")?,
    };
    let arg = match (method, r["mode"].as_str().unwrap_or("probe")) {
        ("inspect", "on_input_change") if p.get("precheck").is_none() => return Ok(status("ok")),
        ("inspect", "on_input_change") => "precheck",
        ("inspect", "probe") => "check",
        ("apply", _) => "apply",
        _ => bail!("E_PLUGIN_METHOD"),
    };
    let argv = p[arg]
        .as_array()
        .context("E_EXEC_ARGV")?
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.contains('\0'))
                .context("E_EXEC_ARGV")
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!argv.is_empty() && !argv[0].is_empty(), "E_EXEC_ARGV");
    let batch = match p.get("batch") {
        Some(v) => v.as_bool().context("E_EXEC_ARGV")?,
        None => false,
    };
    let mut c = if batch {
        #[cfg(windows)]
        {
            situ_pal::cmd_shim(std::path::Path::new(argv[0]), &argv[1..])?
        }
        #[cfg(not(windows))]
        {
            bail!("E_EXEC_BATCH_PLATFORM")
        }
    } else {
        #[cfg(windows)]
        ensure!(
            std::path::Path::new(argv[0])
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe")),
            "E_EXEC_NATIVE_REQUIRED"
        );
        let mut c = Command::new(argv[0]);
        c.args(&argv[1..]);
        c
    };
    if let Some(dir) = r["unit_dir"].as_str() {
        #[cfg(windows)]
        let dir = dir
            .strip_prefix(r"\\?\")
            .filter(|s| s.as_bytes().get(1) == Some(&b':'))
            .unwrap_or(dir);
        c.current_dir(dir);
    }
    let output = run(c, ms)?;
    if method == "inspect" {
        return Ok(status(match output.status.code() {
            Some(0) => "ok",
            Some(2) if arg == "check" => "pending",
            _ => "blocked",
        }));
    }
    ensure!(output.status.success(), "E_EFFECT_FAILED");
    // An arbitrary program may hand work to an external queue. Only a declared synchronous
    // action supplies the extra fact that a normal exit did not merely enqueue the operation.
    Ok(receipt(p["synchronous"].as_bool().unwrap_or(false)))
}
