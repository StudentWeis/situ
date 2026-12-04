use super::{Cli, Command, Diagnostic, engine};
use serde_json::json;
use std::{
    io::{self, Write},
    process::ExitCode,
    thread,
    time::Duration,
};

/// Polling reads only: no watcher database and no repository or target locks.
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
    };
    let mut prior = None;
    let mut emitted = None;
    loop {
        let (event, code) = match engine::run(cli, &request) {
            Ok((mut report, code)) => {
                if code == 0
                    && report["atoms"].as_array().is_some_and(|v| !v.is_empty())
                    && let Some(plan) = report["plan_digest"].as_str()
                {
                    let mut argv = vec![
                        "situ".to_owned(),
                        "--repo".into(),
                        cli.repo.display().to_string(),
                    ];
                    for (flag, path) in [("--home", &cli.home), ("--state-dir", &cli.state_dir)] {
                        if let Some(path) = path {
                            argv.extend([flag.into(), path.display().to_string()]);
                        }
                    }
                    if let Some(p) = &cli.profile {
                        argv.extend(["--profile".into(), p.clone()])
                    }
                    for f in &cli.feature {
                        argv.extend(["--feature".into(), f.clone()])
                    }
                    if let Some(only) = &cli.only {
                        argv.extend(["--only".into(), only.clone()]);
                    }
                    if cli.prefer_local {
                        argv.push("--prefer-local".into());
                    }
                    argv.push("pull".into());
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
            Err(Diagnostic(code, path, status)) => (
                json!({"event":"watch_blocked","code":code,"file":path}),
                status,
            ),
        };
        let event = engine::report(cli, event, code);
        if (once || prior.as_ref() == Some(&event)) && emitted.as_ref() != Some(&event) {
            let mut stdout = io::stdout().lock();
            let result = if json_events || cli.json {
                writeln!(stdout, "{event}")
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
