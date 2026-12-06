use super::{Cli, Command, Diagnostic, engine, human};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
    thread,
    time::{Duration, UNIX_EPOCH},
};

type StatStamp = Vec<(PathBuf, Option<(u64, u128)>)>;

fn stat_paths(paths: &BTreeSet<PathBuf>) -> StatStamp {
    paths
        .iter()
        .map(|p| {
            let sig = fs::symlink_metadata(p).ok().map(|m| {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                (m.len(), mtime)
            });
            (p.clone(), sig)
        })
        .collect()
}

fn watched_files(cli: &Cli, report: &Value) -> (BTreeSet<PathBuf>, bool) {
    let mut files = BTreeSet::new();
    let mut all_file_backed = true;
    files.insert(cli.repo.join("situ.toml"));
    for key in ["atoms", "blocked", "items"] {
        if let Some(rows) = report.get(key).and_then(Value::as_array) {
            for row in rows {
                for field in ["target", "source", "manifest", "file"] {
                    if let Some(p) = row.get(field).and_then(Value::as_str) {
                        files.insert(PathBuf::from(p));
                    }
                }
            }
        }
    }
    if let Some(targets) = report.get("watch_targets").and_then(Value::as_array) {
        for t in targets {
            if t.get("kind").and_then(Value::as_str) == Some("file")
                && let Some(p) = t.get("path").and_then(Value::as_str)
            {
                files.insert(PathBuf::from(p));
            } else {
                all_file_backed = false;
            }
        }
    }
    (files, all_file_backed)
}

fn push_opt(argv: &mut Vec<String>, flag: &str, value: &str) {
    if value.starts_with('-') {
        argv.push(format!("{flag}={value}"));
    } else {
        argv.extend([flag.into(), value.into()]);
    }
}

/// Polling reads with stat-change fast-path: no watcher database and no repository or target locks.
pub(super) fn run(
    cli: &Cli,
    units: &[String],
    json_events: bool,
    interval_ms: u64,
    once: bool,
) -> ExitCode {
    let request = Command::PullDiff {
        units: units.into(),
        only_drift: true,
        diff: false,
    };
    let use_human = !json_events && !cli.json && (cli.human || io::stdout().is_terminal());
    let mut prior = None;
    let mut emitted = None;
    let mut cached_files: Option<(BTreeSet<PathBuf>, StatStamp, bool)> = None;
    let mut idle_ticks = 0u32;

    loop {
        if !once
            && let Some((files, prev_stamp, all_file_backed)) = &cached_files
            && *all_file_backed
            && idle_ticks < 20
            && !files.is_empty()
            && stat_paths(files) == *prev_stamp
        {
            idle_ticks += 1;
            thread::sleep(Duration::from_millis(interval_ms));
            continue;
        }
        idle_ticks = 0;

        let (event, code) = match engine::run(cli, &request) {
            Ok((mut report, code)) => {
                if !once && code == 0 {
                    let (files, all_file_backed) = watched_files(cli, &report);
                    let stamp = stat_paths(&files);
                    cached_files = Some((files, stamp, all_file_backed));
                } else {
                    cached_files = None;
                }
                if code == 0
                    && report["atoms"].as_array().is_some_and(|v| !v.is_empty())
                    && let Some(plan) = report["plan_digest"].as_str()
                {
                    let mut argv = vec!["situ".to_owned()];
                    push_opt(&mut argv, "--repo", &cli.repo.display().to_string());
                    for (flag, path) in [("--home", &cli.home), ("--state-dir", &cli.state_dir)] {
                        if let Some(path) = path {
                            push_opt(&mut argv, flag, &path.display().to_string());
                        }
                    }
                    if let Some(p) = &cli.profile {
                        push_opt(&mut argv, "--profile", p);
                    }
                    for f in &cli.feature {
                        push_opt(&mut argv, "--feature", f);
                    }
                    if let Some(only) = &cli.only {
                        push_opt(&mut argv, "--only", only);
                    }
                    if cli.prefer_local {
                        argv.push("--prefer-local".into());
                    }
                    argv.push("pull".into());
                    if units.iter().any(|u| u.starts_with('-')) {
                        argv.push("--".into());
                    }
                    argv.extend(units.iter().cloned());
                    argv.extend(["--only-drift".into(), "--expect-plan".into(), plan.into()]);
                    report["suggested_argv"] = json!(argv);
                }
                if json_events {
                    report["event"] = json!(if code == 0 {
                        "watch_updated"
                    } else {
                        "watch_blocked"
                    });
                }
                (report, code)
            }
            Err(Diagnostic(code, path, status, io_kind)) => {
                cached_files = None;
                let mut err_obj = json!({"event":"watch_blocked","code":code,"file":path});
                if let Some(kind) = io_kind {
                    err_obj["io_kind"] = json!(kind);
                }
                (err_obj, status)
            }
        };
        let event = engine::report(cli, event, code);
        if (once || prior.as_ref() == Some(&event)) && emitted.as_ref() != Some(&event) {
            let mut stdout = io::stdout().lock();
            let result = if json_events || cli.json {
                writeln!(stdout, "{event}")
            } else if use_human {
                write!(stdout, "{}", human::render(&event))
            } else {
                writeln!(stdout, "{event:#}")
            };
            if result.and_then(|()| stdout.flush()).is_err() {
                return ExitCode::FAILURE;
            }
            emitted = Some(event.clone());
        }
        if once {
            return ExitCode::from(code);
        }
        prior = Some(event);
        thread::sleep(Duration::from_millis(interval_ms));
    }
}
