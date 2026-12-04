use super::*;
use situ_core::runtime::{self as sm, Decision, Previous, Target};
use std::num::NonZeroUsize;
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum State {
    Converged {
        #[serde(default)]
        receipt: Value,
        last_input_hash: String,
        action_version: Option<String>,
        action_digest: String,
    },
    Acknowledged {
        #[serde(default)]
        receipt: Value,
        last_input_hash: String,
        action_version: Option<String>,
        action_digest: String,
    },
    InProgress(Attempt),
    Confirmed {
        #[serde(flatten)]
        attempt: Attempt,
        not_committed: bool,
    },
    Verifying {
        #[serde(flatten)]
        attempt: Attempt,
        settled: bool,
    },
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Attempt {
    attempt_hash: String,
    attempt_action_digest: String,
    attempt_auth_digest: String,
    dispatches: Vec<Dispatch>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Dispatch {
    attempt_id: String,
    receipt: Value,
}
impl State {
    pub(super) fn confirm(&mut self, outcome: &str, expected: &str, p: &Path) -> R<()> {
        if matches!(self, Self::Confirmed { .. }) || hash(&json!(&*self)) != expected {
            return Err(err("E_INTENT_CHANGED", p));
        }
        let a = self
            .attempt()
            .cloned()
            .ok_or_else(|| err("E_INTENT_CHANGED", p))?;
        let not_committed = match outcome {
            "settled" => false,
            "not_committed" => true,
            _ => return Err(err("E_CONFIRM_OUTCOME", p)),
        };
        *self = Self::Confirmed {
            attempt: a,
            not_committed,
        };
        Ok(())
    }
    pub(super) fn attempt(&self) -> Option<&Attempt> {
        match self {
            Self::InProgress(a)
            | Self::Verifying { attempt: a, .. }
            | Self::Confirmed { attempt: a, .. } => Some(a),
            _ => None,
        }
    }
    pub(super) fn receipt(&self) -> Value {
        match self {
            Self::Converged { receipt, .. } | Self::Acknowledged { receipt, .. } => receipt.clone(),
            _ => self
                .attempt()
                .and_then(|a| a.dispatches.last())
                .map(|d| d.receipt.clone())
                .unwrap_or_default(),
        }
    }
    fn last(&self) -> Option<&str> {
        match self {
            Self::Converged {
                last_input_hash, ..
            }
            | Self::Acknowledged {
                last_input_hash, ..
            } => Some(last_input_hash),
            _ => None,
        }
    }
}
fn task(j: &Job) -> (Mode, Policy, &[String], &Option<String>) {
    let Task::Effect {
        mode,
        policy,
        watch,
        version,
    } = &j.task
    else {
        unreachable!()
    };
    (*mode, *policy, watch, version)
}
fn watch_patterns(j: &Job, e: &Env) -> R<Vec<glob::Pattern>> {
    task(j)
        .2
        .iter()
        .map(|x| {
            let path = j.dir.join(e.expand(x, &j.dir, 0)?);
            let pat = path
                .to_str()
                .ok_or_else(|| err("E_PATH_ENCODING", &j.dir))?;
            glob::Pattern::new(pat).map_err(|_| err("E_GLOB", &j.dir))
        })
        .collect()
}

fn observed(j: &Job, h: &Host<'_>, groups: &shared::Groups) -> R<BTreeMap<PathBuf, String>> {
    let patterns = watch_patterns(j, h.e)?;
    groups.observed_hashes(|p| patterns.iter().any(|pat| pat.matches_path(p)))
}

fn inputs(
    j: &Job,
    e: &Env,
    rows: &[Row],
    projected: &BTreeMap<PathBuf, String>,
) -> R<(String, Value)> {
    let (_, _, _, version) = task(j);
    let mut paths = BTreeMap::<PathBuf, String>::new();
    for matcher in watch_patterns(j, e)? {
        let matches = glob::glob(matcher.as_str()).map_err(|_| err("E_GLOB", &j.dir))?;
        for p in matches {
            let p = p.map_err(|_| err("E_WATCH_INPUT", &j.dir))?;
            if !p.is_file() {
                return Err(err("E_WATCH_INPUT", &p));
            }
            paths.insert(p.clone(), digest(&disk(fs::read(&p), &p)?));
        }
        for (path, digest) in projected.iter().filter(|(p, _)| matcher.matches_path(p)) {
            paths.insert(path.clone(), digest.clone());
        }
        for row in rows.iter().filter(|row| matcher.matches_path(&row.target)) {
            if row.action == "prune" {
                paths.remove(&row.target);
            } else if row.action != "release" {
                let d = match row.kind {
                    Kind::File => row.desired.clone(),
                    Kind::Link => digest(&disk(fs::read(&row.source), &row.source)?),
                };
                paths.insert(row.target.clone(), d);
            }
        }
    }
    Ok((
        hash(&json!([
            paths,
            j.params,
            j.claims,
            version,
            task(j).0,
            task(j).1
        ])),
        json!(paths.keys().collect::<Vec<_>>()),
    ))
}
fn view(
    j: &Job,
    h: &Host<'_>,
    state: Option<&State>,
    rows: &[Row],
    projected: &BTreeMap<PathBuf, String>,
) -> R<(&'static str, Value, String, Value)> {
    let (mode, policy, _, _) = task(j);
    let (input, watch) = inputs(j, h.e, rows, projected)?;
    let pending = state.and_then(State::attempt);
    let last = state.and_then(State::last);
    let req = json!({"watch_resolved":watch,"input_hash":input,"last_input_hash":last,"input_changed":last!=Some(&input),"in_progress":pending.is_some(),"attempt_hash":pending.map(|a|&a.attempt_hash),"pending_dispatches":pending.map(|a|a.dispatches.as_slice()).unwrap_or_default(),"mode":mode});
    let resp = h.call(j, "inspect", req.clone()).map_err(|x| {
        if pending.is_some() {
            err("E_EFFECT_OUTCOME_UNKNOWN", &j.dir)
        } else {
            x
        }
    })?;
    if pending.is_none()
        && (resp["status"] == "deferred"
            || resp["status"] == "pending" && resp["reason"] == "deferred")
    {
        if !resp["evidence"].is_object()
            || resp["evidence"].as_object().is_none_or(|e| e.is_empty())
            || !resp["after"].is_string()
        {
            return Err(err("E_DEFERRED_PRECONDITION", &j.dir));
        }
        return Ok((
            "deferred",
            json!({"after":resp["after"],"evidence_digest":hash(&resp["evidence"]),"watch_resolved":watch}),
            input,
            req,
        ));
    }
    let t = match resp["status"].as_str() {
        Some("ok") => Target::Ok,
        Some("pending") => Target::Pending,
        Some("activating") => Target::Activating,
        Some("blocked") => Target::Blocked,
        Some("skipped") => Target::Skipped,
        _ => return Err(err("E_PLUGIN_PROTOCOL", &j.dir)),
    };
    let decision = if let Some(a) = pending {
        let prev = if let Some(State::Confirmed { not_committed, .. }) = state {
            if *not_committed {
                Previous::NotCommitted
            } else {
                Previous::Settled
            }
        } else if matches!(state, Some(State::Verifying { settled: true, .. })) {
            Previous::Settled
        } else {
            match resp["previous_attempt"].as_str() {
                Some("settled") => Previous::Settled,
                Some("not_committed") => Previous::NotCommitted,
                Some("in_flight") => Previous::InFlight,
                _ => Previous::Unknown,
            }
        };
        let matches = a.attempt_hash == input
            && a.attempt_action_digest == j.action_digest
            && a.attempt_auth_digest == j.auth_digest;
        let count = NonZeroUsize::new(a.dispatches.len()).ok_or_else(|| err("E_LEDGER", &j.dir))?;
        let p = match policy {
            Policy::Block => sm::Policy::Block,
            Policy::DedupOpId => sm::Policy::DedupOpId,
            Policy::OverlapSafe => sm::Policy::OverlapSafe,
        };
        let target = if mode == Mode::OnInputChange && t == Target::Ok {
            Target::Pending
        } else {
            t
        };
        if mode == Mode::OnInputChange
            && matches!(state, Some(State::Verifying { .. }))
            && prev == Previous::Settled
            && matches
            && !matches!(t, Target::Blocked | Target::Skipped | Target::Activating)
        {
            "acknowledge"
        } else {
            match sm::recover(target, prev, matches, count, p) {
                Decision::Converged => "record",
                Decision::BlockUnknown => "E_EFFECT_OUTCOME_UNKNOWN",
                Decision::Wait => "activating",
                Decision::Retry => "retry",
                Decision::AppendDispatch => "overlap",
                Decision::ResendSameId => "resend",
                Decision::Replan => "replan",
            }
        }
    } else {
        match t {
            Target::Skipped => "skipped",
            Target::Blocked => "E_EFFECT_BLOCKED",
            Target::Activating => "activating",
            _ if mode == Mode::OnInputChange => {
                if matches!(state,Some(State::Acknowledged{last_input_hash,..}) if last_input_hash==&input)
                {
                    "ok"
                } else {
                    "apply"
                }
            }
            Target::Ok if matches!(state,Some(State::Converged{last_input_hash,action_digest,..}) if last_input_hash==&input && action_digest==&j.action_digest) => {
                "ok"
            }
            Target::Ok => "record",
            Target::Pending => "apply",
        }
    };
    Ok((
        decision,
        json!({"previous":state.map(|s|hash(&json!(s))),"intent_digest":state.filter(|s|s.attempt().is_some()).map(|s|hash(&json!(s))),"watch_resolved":watch}),
        input,
        req,
    ))
}
pub(super) fn inspect(
    j: &mut Job,
    h: &Host<'_>,
    l: &Ledger,
    rows: &[Row],
    projected: &BTreeMap<PathBuf, String>,
    warnings: &mut Vec<Value>,
) -> R<()> {
    let s = l.live.runtime.get(&j.id);
    let (dec, ev, input, _) = view(j, h, s, rows, projected)?;
    if matches!(s,Some(State::Acknowledged{action_digest,..}) if action_digest!=&j.action_digest)
        && dec == "ok"
    {
        warnings.push(json!({"id":j.id,"code":"W_EFFECT_ACTION_CHANGED"}));
    }
    j.decision = dec;
    j.evidence = ev;
    j.input_hash = input;
    Ok(())
}
fn complete(j: &Job, ack: bool, receipt: Value) -> State {
    let (_, _, _, v) = task(j);
    if ack {
        State::Acknowledged {
            receipt,
            last_input_hash: j.input_hash.clone(),
            action_digest: j.action_digest.clone(),
            action_version: v.clone(),
        }
    } else {
        State::Converged {
            receipt,
            last_input_hash: j.input_hash.clone(),
            action_digest: j.action_digest.clone(),
            action_version: v.clone(),
        }
    }
}
pub(super) fn commit(j: &Job, h: &Host<'_>, l: &mut Ledger, groups: &shared::Groups) -> R<()> {
    let state = l.live.runtime.get(&j.id);
    let (decision, _, input, mut req) = view(j, h, state, &[], &observed(j, h, groups)?)?;
    if input != j.input_hash {
        return Err(err("E_PLAN_CHANGED", &j.dir));
    }
    if decision == "skipped" && j.decision != "skipped" {
        return Err(err("E_PLAN_CHANGED", &j.dir));
    }
    if matches!(decision, "ok" | "skipped") {
        return Ok(());
    }
    if matches!(decision, "record" | "acknowledge") {
        l.live.runtime.insert(
            j.id.clone(),
            complete(
                j,
                decision == "acknowledge",
                state.map(State::receipt).unwrap_or_default(),
            ),
        );
        return h.save(l);
    }
    if decision != j.decision && !(decision == "apply" && j.decision == "deferred") {
        return Err(err("E_PLAN_CHANGED", &j.dir));
    }
    if decision == "replan" {
        l.live.runtime.remove(&j.id);
        h.save(l)?;
        return Err(err("E_REPLAN", &j.dir));
    }
    let mut a = match decision {
        "apply" | "retry" => Attempt {
            attempt_hash: input,
            attempt_action_digest: j.action_digest.clone(),
            attempt_auth_digest: j.auth_digest.clone(),
            dispatches: vec![],
        },
        "resend" | "overlap" => state
            .and_then(State::attempt)
            .cloned()
            .ok_or_else(|| err("E_LEDGER", &j.dir))?,
        "activating" => return Err(err("E_ACTIVATING", &j.dir)),
        _ => return Err(err("E_EFFECT_OUTCOME_UNKNOWN", &j.dir)),
    };
    if decision != "resend" {
        a.dispatches.push(Dispatch {
            attempt_id: next_id(l, &j.id)?,
            receipt: Value::Null,
        });
    }
    let index = a.dispatches.len() - 1;
    req["attempt_id"] = json!(a.dispatches[index].attempt_id);
    req["pending_dispatches"] = json!(a.dispatches);
    // A deduplicated retry that obtains no new evidence must retain the old phase.
    if decision != "resend" {
        l.live
            .runtime
            .insert(j.id.clone(), State::InProgress(a.clone()));
        h.save(l)?;
    }
    let mut checkpoint = |v: Value| {
        a.dispatches[index].receipt = v;
        let updated = match l.live.runtime.get(&j.id) {
            Some(State::Verifying { settled, .. }) => State::Verifying {
                attempt: a.clone(),
                settled: *settled,
            },
            _ => State::InProgress(a.clone()),
        };
        l.live.runtime.insert(j.id.clone(), updated);
        h.save(l)
    };
    let resp = h
        .call_write(j, "apply", req, &mut checkpoint)
        .map_err(|_| err("E_EFFECT_OUTCOME_UNKNOWN", &j.dir))?;
    if resp["committed"].as_bool() != Some(true) {
        return Err(err("E_EFFECT_OUTCOME_UNKNOWN", &j.dir));
    }
    a.dispatches[index].receipt = resp["receipt"].clone();
    let settled = resp["settled"].as_bool().unwrap_or(false) && a.dispatches.len() == 1;
    if task(j).0 == Mode::OnInputChange
        && (decision == "apply" || decision == "retry" || decision == "resend" && settled)
    {
        l.live
            .runtime
            .insert(j.id.clone(), complete(j, true, resp["receipt"].clone()));
        return h.save(l);
    }
    l.live.runtime.insert(
        j.id.clone(),
        State::Verifying {
            attempt: a,
            settled,
        },
    );
    h.save(l)?;
    let (d, _, input, _) = view(
        j,
        h,
        l.live.runtime.get(&j.id),
        &[],
        &observed(j, h, groups)?,
    )?;
    if !matches!(d, "record" | "acknowledge") || input != j.input_hash {
        return Err(err("E_EFFECT_NOT_CONVERGED", &j.dir));
    }
    l.live.runtime.insert(
        j.id.clone(),
        complete(
            j,
            d == "acknowledge",
            l.live
                .runtime
                .get(&j.id)
                .map(State::receipt)
                .unwrap_or_default(),
        ),
    );
    h.save(l)
}
