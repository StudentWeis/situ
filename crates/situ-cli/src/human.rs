//! Concise human-readable terminal rendering for situ reports.
use serde_json::Value;
use std::fmt::Write as _;

fn quote_arg(s: &str) -> String {
    if s.is_empty()
        || s.bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"_-./:=@,+".contains(&b))
    {
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s.to_owned()
    }
}

fn format_argv(argv: &[Value]) -> String {
    argv.iter()
        .filter_map(Value::as_str)
        .map(quote_arg)
        .collect::<Vec<_>>()
        .join(" ")
}

fn tag(status: &str) -> &'static str {
    match status {
        "publish" | "apply" | "applied" | "recorded" | "record" | "completed" => "+",
        "prune" | "pruned" | "remove" | "removed" | "release" | "released" | "abandoned" => "-",
        "pull" | "pulled" => "<",
        "blocked" | "failed" | "outcome_unknown" => "!",
        "skipped" | "deferred" | "activating" | "pending_activation" | "acknowledged" => "~",
        _ => "*",
    }
}

pub(crate) fn render(report: &Value) -> String {
    let mut out = String::new();

    if let Some(summary) = report.get("summary").and_then(Value::as_object) {
        let outcome = summary
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let items = summary.get("items").and_then(Value::as_u64).unwrap_or(0);
        let unchanged = summary
            .get("unchanged")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let warnings = summary.get("warnings").and_then(Value::as_u64).unwrap_or(0);
        let _ = writeln!(
            out,
            "situ: {outcome} ({items} item(s), {unchanged} unchanged, {warnings} warning(s))"
        );
    }

    if let Some(repo_id) = report.get("repo_id").and_then(Value::as_str)
        && let Some(units) = report.get("units").and_then(Value::as_array)
    {
        let _ = writeln!(out, "repo: {repo_id} ({} unit(s))", units.len());
        for u in units {
            if let Some(name) = u.as_str() {
                let _ = writeln!(out, "  - {name}");
            } else if let Some(name) = u.get("name").and_then(Value::as_str) {
                let path = u.get("path").and_then(Value::as_str).unwrap_or("");
                let r = u.get("resources").and_then(Value::as_u64).unwrap_or(0);
                let s = u.get("stores").and_then(Value::as_u64).unwrap_or(0);
                let e = u.get("effects").and_then(Value::as_u64).unwrap_or(0);
                let _ = writeln!(
                    out,
                    "  - {name} ({path}): {r} resource(s), {s} store(s), {e} effect(s)"
                );
            }
        }
    }

    if let Some(active) = report.get("active_profile") {
        let name = active.as_str().unwrap_or("(none)");
        let _ = writeln!(out, "active profile: {name}");
        if let Some(avail) = report.get("available").and_then(Value::as_array) {
            let list: Vec<&str> = avail.iter().filter_map(Value::as_str).collect();
            let _ = writeln!(
                out,
                "available profiles: {}",
                if list.is_empty() {
                    "(none)".to_owned()
                } else {
                    list.join(", ")
                }
            );
        }
    }

    if let Some(enabled) = report.get("enabled").and_then(Value::as_array)
        && report.get("optional").is_some()
    {
        let fmt_list = |k: &str| {
            let vals: Vec<&str> = report[k]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if vals.is_empty() {
                "(none)".to_owned()
            } else {
                vals.join(", ")
            }
        };
        let _ = writeln!(out, "required features: {}", fmt_list("required"));
        let _ = writeln!(out, "optional features: {}", fmt_list("optional"));
        let _ = writeln!(
            out,
            "enabled features:  {}",
            enabled
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    if let Some(items) = report.get("items").and_then(Value::as_array)
        && !items.is_empty()
    {
        let _ = writeln!(out, "\nItems:");
        for item in items {
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("reported");
            let label = item
                .get("target")
                .or_else(|| item.get("id"))
                .or_else(|| item.get("file"))
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("<item>");
            let mut line = format!("  [{}] {status:<12} {label}", tag(status));
            if let Some(code) = item.get("code").and_then(Value::as_str) {
                let _ = write!(line, " ({code}");
                if let Some(kind) = item.get("io_kind").and_then(Value::as_str) {
                    let _ = write!(line, ": {kind}");
                }
                line.push(')');
            }
            if let Some(origin) = item.get("origin").and_then(Value::as_object)
                && let (Some(f), Some(l), Some(c)) = (
                    origin.get("file").and_then(Value::as_str),
                    origin.get("line").and_then(Value::as_u64),
                    origin.get("column").and_then(Value::as_u64),
                )
            {
                let _ = write!(line, " at {f}:{l}:{c}");
            }
            let _ = writeln!(out, "{line}");
            if let Some(resolutions) = item.get("resolutions").and_then(Value::as_array) {
                for r in resolutions {
                    if let (Some(id), Some(argv)) = (
                        r.get("id").and_then(Value::as_str),
                        r.get("argv").and_then(Value::as_array),
                    ) {
                        let _ = writeln!(out, "      -> {id}: {}", format_argv(argv));
                    }
                }
            }
        }
    }

    if let Some(diffs) = report.get("diffs").and_then(Value::as_array)
        && !diffs.is_empty()
    {
        let _ = writeln!(out, "\nDiffs:");
        for d in diffs {
            let label = d
                .get("target")
                .or_else(|| d.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("<item>");
            if d.get("redacted") == Some(&Value::Bool(true)) {
                let _ = writeln!(out, "  {label}: [redacted]");
            } else if d.get("binary") == Some(&Value::Bool(true)) {
                let _ = writeln!(out, "  {label}: [binary file differs]");
            } else if let Some(unified) = d.get("unified").and_then(Value::as_str) {
                let _ = write!(out, "{unified}");
            } else if d.get("kind").and_then(Value::as_str) == Some("link") {
                let _ = writeln!(
                    out,
                    "  link {label}: {} -> {}",
                    d.get("from").and_then(Value::as_str).unwrap_or("(absent)"),
                    d.get("to").and_then(Value::as_str).unwrap_or("(removed)")
                );
            } else if d.get("repo_value").is_some() || d.get("local_value").is_some() {
                let _ = writeln!(out, "  {label}:");
                let _ = writeln!(out, "    - repo:  {}", d["repo_value"]);
                let _ = writeln!(out, "    + local: {}", d["local_value"]);
            }
        }
    }

    if let Some(warnings) = report.get("warnings").and_then(Value::as_array)
        && !warnings.is_empty()
    {
        let _ = writeln!(out, "\nWarnings:");
        for w in warnings {
            let code = w.get("code").and_then(Value::as_str).unwrap_or("W_WARNING");
            let msg = w.get("message").and_then(Value::as_str).unwrap_or("");
            if msg.is_empty() {
                let _ = writeln!(out, "  ! {code}");
            } else {
                let _ = writeln!(out, "  ! {code}: {msg}");
            }
        }
    }

    if let Some(digest) = report.get("plan_digest").and_then(Value::as_str) {
        let _ = writeln!(out, "\nplan_digest: {digest}");
    }

    if let Some(resolutions) = report.get("resolutions").and_then(Value::as_array)
        && !resolutions.is_empty()
    {
        let _ = writeln!(out, "\nNext:");
        for r in resolutions {
            if let (Some(id), Some(argv)) = (
                r.get("id").and_then(Value::as_str),
                r.get("argv").and_then(Value::as_array),
            ) {
                let _ = writeln!(out, "  {id}: {}", format_argv(argv));
            }
        }
    }

    if out.is_empty() {
        format!("{report:#}\n")
    } else {
        out
    }
}
