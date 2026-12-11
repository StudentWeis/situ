use super::*;
use situ_core::store::{Outcome, Recovery, recover};
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub(super) base: Option<String>,
    #[serde(default)]
    pub(super) pending_activation: bool,
    intent: Option<Intent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed: Option<(String, bool)>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    op_id: String,
    expected: Option<String>,
    desired: String,
    action_digest: String,
    auth_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<Binding>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    address_digest: String,
    claims_digest: String,
    meta: removal::Meta,
}
fn address(j: &Job) -> String {
    hash(&json!([j.dir, j.plugin, j.params, payload(j).0]))
}
/// Never ask the new address what happened to a dispatch at the old address.
pub(super) fn bind(j: &mut Job, s: &State, claims: &[Claim], e: &Env) -> R<()> {
    let i = s.intent.as_ref().ok_or_else(|| err("E_LEDGER", &j.dir))?;
    let b = i
        .binding
        .as_ref()
        .ok_or_else(|| err("E_STORE_OUTCOME_UNKNOWN", &j.dir))?;
    if hash(&json!(claims)) != b.claims_digest {
        return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir));
    }
    if address(j) != b.address_digest {
        let original = b.meta.job(&j.id, claims, e)?;
        if address(&original) != b.address_digest {
            return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir));
        }
        let goal = payload(j).1.clone();
        let requested_address = address(j);
        let declaration = std::mem::take(&mut j.declaration);
        *j = original;
        j.requested_address_digest = Some(requested_address);
        j.declaration = declaration;
        if let Task::Store { desired, .. } = &mut j.task {
            *desired = goal;
        }
    }
    Ok(())
}
pub(super) fn check_binding(j: &Job, s: &State) -> R<()> {
    let i = s.intent.as_ref().unwrap();
    // A replacement cannot attest to its predecessor. An operator's digest-bound
    // not-committed confirmation is independent evidence; changed digests force a replan.
    if (j.action_digest != i.action_digest || j.auth_digest != i.auth_digest)
        && s.confirmed_outcome() != Some(Outcome::NotCommitted)
    {
        return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir));
    }
    Ok(())
}
pub(super) struct Read {
    pub(super) value: Value,
    pub(super) hash: Option<String>,
    outcome: Outcome,
    pub(super) pending: bool,
}
impl State {
    pub(super) fn intent_digest(&self) -> Option<String> {
        self.intent.as_ref().map(|i| hash(&json!(i)))
    }
    fn confirmed_outcome(&self) -> Option<Outcome> {
        let (digest, committed) = self.confirmed.as_ref()?;
        (self.intent_digest().as_ref() == Some(digest)).then_some(if *committed {
            Outcome::Committed
        } else {
            Outcome::NotCommitted
        })
    }
    pub(super) fn confirm(&mut self, outcome: &str, expected: &str, p: &Path) -> R<()> {
        if self.intent_digest().as_deref() != Some(expected) || self.confirmed.is_some() {
            return Err(err("E_INTENT_CHANGED", p));
        }
        let committed = match outcome {
            "committed" => true,
            "not_committed" => false,
            _ => return Err(err("E_CONFIRM_OUTCOME", p)),
        };
        self.confirmed = Some((expected.into(), committed));
        Ok(())
    }
    pub(super) fn unresolved(&self) -> bool {
        self.intent.is_some()
    }
}
fn payload(j: &Job) -> (&str, &Value) {
    let Task::Store { key, desired } = &j.task else {
        unreachable!()
    };
    (key, desired)
}
pub(super) fn item<'a>(r: &'a Value, key: &str) -> Option<&'a Value> {
    let items = r["items"].as_array()?;
    (items.len() == 1 && items[0]["key"].as_str() == Some(key)).then(|| &items[0])
}
fn typed(v: &Value) -> bool {
    serde_json::from_value::<situ_protocol::TypedValue>(v.clone()).is_ok()
}
pub(super) fn read(j: &Job, h: &Host<'_>, s: &State) -> R<Read> {
    let (key, desired) = payload(j);
    if !typed(desired) {
        return Err(err("E_STORE_TYPE", &j.dir));
    }
    let op = s.intent.as_ref().map(|i| i.op_id.as_str());
    let resp = h.call(j, "read_batch", json!({"items":[{"key":key,"op_id":op}]}))?;
    let r = item(&resp, key).ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
    let v = r
        .get("value")
        .filter(|v| v.is_null() || typed(v))
        .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
    let outcome = if let Some(confirmed) = s.confirmed_outcome() {
        confirmed
    } else if op.is_some() && op == r["op_id"].as_str() {
        match r["outcome"].as_str() {
            Some("committed") => Outcome::Committed,
            Some("not_committed") => Outcome::NotCommitted,
            _ => Outcome::Unknown,
        }
    } else {
        Outcome::Unknown
    };
    if !matches!(
        r["activation"].as_str(),
        None | Some("active" | "pending_activation")
    ) {
        return Err(err("E_PLUGIN_PROTOCOL", &j.dir));
    }
    Ok(Read {
        value: v.clone(),
        hash: (!v.is_null()).then(|| hash(v)),
        pending: r["activation"] == "pending_activation",
        outcome,
    })
}
fn decide(j: &Job, s: &State, r: &Read, prefer_repo: bool) -> (&'static str, Value) {
    let (_, desired) = payload(j);
    let goal = hash(desired);
    let evidence = json!({"base":s.base,"local":r.hash,"desired":goal,"op_id":s.intent.as_ref().map(|i|&i.op_id),"intent_digest":s.intent_digest(),"pending_activation":r.pending});
    let decision = if let Some(i) = &s.intent {
        match recover(
            match r.outcome {
                Outcome::Unknown => Outcome::Unknown,
                Outcome::NotCommitted => Outcome::NotCommitted,
                Outcome::Committed => Outcome::Committed,
            },
            j.requested_address_digest.is_none()
                && i.expected == r.hash
                && i.desired == goal
                && i.action_digest == j.action_digest
                && i.auth_digest == j.auth_digest,
        ) {
            Recovery::RepairBaseline => "repair_committed",
            Recovery::RetrySameId => "retry",
            Recovery::Replan => "replan",
            Recovery::BlockUnknown => "E_STORE_OUTCOME_UNKNOWN",
        }
    } else if r.pending {
        if s.base.as_ref() == Some(&goal) {
            "pending_activation"
        } else {
            "E_PENDING_ACTIVATION"
        }
    } else {
        match compare(&goal, s.base.as_ref(), r.hash.as_ref()) {
            Difference::Create | Difference::RepoUpdate => "apply",
            Difference::Equal { repair_base: true } => "record",
            Difference::Equal { repair_base: false } if s.pending_activation != r.pending => {
                "record"
            }
            Difference::Equal { repair_base: false } => "ok",
            Difference::LocalDrift | Difference::Conflict | Difference::Unbaselined
                if prefer_repo && !r.pending =>
            {
                "apply"
            }
            Difference::LocalDrift => "E_LOCAL_DRIFT",
            Difference::Conflict => "E_CONFLICT",
            Difference::Unbaselined => "E_UNBASELINED",
        }
    };
    (decision, evidence)
}

pub(super) fn read_many(jobs: &[&Job], h: &Host<'_>, l: &Ledger) -> R<BTreeMap<String, Read>> {
    if jobs.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut items = Vec::with_capacity(jobs.len());
    for j in jobs {
        let (key, desired) = payload(j);
        if !typed(desired) {
            return Err(err("E_STORE_TYPE", &j.dir));
        }
        let op = l
            .live
            .stores
            .get(&j.id)
            .and_then(|s| s.intent.as_ref())
            .map(|i| i.op_id.as_str());
        items.push(json!({"key": key, "op_id": op}));
    }
    let resp = h.call(jobs[0], "read_batch", json!({"items": items}))?;
    let returned = resp["items"]
        .as_array()
        .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &jobs[0].dir))?;
    if returned.len() != jobs.len() {
        return Err(err("E_PLUGIN_PROTOCOL", &jobs[0].dir));
    }
    let mut out = BTreeMap::new();
    for (j, r) in jobs.iter().zip(returned) {
        let (key, _) = payload(j);
        if r["key"].as_str() != Some(key) {
            return Err(err("E_PLUGIN_PROTOCOL", &j.dir));
        }
        let s = l.live.stores.get(&j.id).cloned().unwrap_or_default();
        let op = s.intent.as_ref().map(|i| i.op_id.as_str());
        let v = r
            .get("value")
            .filter(|v| v.is_null() || typed(v))
            .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
        let outcome = if let Some(confirmed) = s.confirmed_outcome() {
            confirmed
        } else if op.is_some() && op == r["op_id"].as_str() {
            match r["outcome"].as_str() {
                Some("committed") => Outcome::Committed,
                Some("not_committed") => Outcome::NotCommitted,
                _ => Outcome::Unknown,
            }
        } else {
            Outcome::Unknown
        };
        if !matches!(
            r["activation"].as_str(),
            None | Some("active" | "pending_activation")
        ) {
            return Err(err("E_PLUGIN_PROTOCOL", &j.dir));
        }
        out.insert(
            j.id.clone(),
            Read {
                value: v.clone(),
                hash: (!v.is_null()).then(|| hash(v)),
                pending: r["activation"] == "pending_activation",
                outcome,
            },
        );
    }
    Ok(out)
}
pub(super) fn inspect_with_read(j: &mut Job, h: &Host<'_>, l: &Ledger, pre: Option<Read>) -> R<()> {
    let s = l.live.stores.get(&j.id).cloned().unwrap_or_default();
    let r = match pre {
        Some(r) => r,
        None => read(j, h, &s).map_err(|e| {
            if s.intent.is_some() {
                err("E_STORE_OUTCOME_UNKNOWN", &j.dir)
            } else {
                e
            }
        })?,
    };
    (j.decision, j.evidence) = decide(j, &s, &r, h.e.prefer_repo);
    Ok(())
}
pub(super) fn commit_batch(jobs: &[&Job], h: &Host<'_>, l: &mut Ledger) -> R<Vec<R<()>>> {
    let reads = read_many(jobs, h, l)?;
    let mut states = Vec::with_capacity(jobs.len());
    let mut req_items = Vec::with_capacity(jobs.len());
    let mut op_ids = Vec::with_capacity(jobs.len());
    for j in jobs {
        let mut s = l.live.stores.get(&j.id).cloned().unwrap_or_default();
        let r = reads
            .get(&j.id)
            .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
        let (decision, evidence) = decide(j, &s, r, h.e.prefer_repo);
        if decision != j.decision || evidence != j.evidence {
            return Err(err("E_PLAN_CHANGED", &j.dir));
        }
        let (key, desired) = payload(j);
        let goal = hash(desired);
        s.confirmed = None;
        let id = if let Some(i) = &s.intent {
            i.op_id.clone()
        } else {
            next_id(l, &j.id)?
        };
        s.intent = Some(Intent {
            op_id: id.clone(),
            expected: r.hash.clone(),
            desired: goal,
            action_digest: j.action_digest.clone(),
            auth_digest: j.auth_digest.clone(),
            binding: Some(Binding {
                address_digest: address(j),
                claims_digest: hash(&json!(j.claims)),
                meta: removal::Meta::capture(j),
            }),
        });
        l.live.stores.insert(j.id.clone(), s.clone());
        req_items.push(json!({"key": key, "expected": r.value, "op_id": id, "value": desired}));
        op_ids.push(id);
        states.push(s);
    }
    h.save(l)?;
    let resp = h
        .call(jobs[0], "apply_batch", json!({"items": req_items}))
        .map_err(|_| err("E_STORE_OUTCOME_UNKNOWN", &jobs[0].dir))?;
    let returned = resp["items"]
        .as_array()
        .ok_or_else(|| err("E_STORE_OUTCOME_UNKNOWN", &jobs[0].dir))?;
    if returned.len() != jobs.len() {
        return Err(err("E_STORE_OUTCOME_UNKNOWN", &jobs[0].dir));
    }
    let mut outcomes = Vec::with_capacity(jobs.len());
    for (((j, mut s), id), reply) in jobs.iter().zip(states).zip(op_ids).zip(returned) {
        let (key, desired) = payload(j);
        if reply["key"].as_str() != Some(key) || reply["op_id"] != id {
            outcomes.push(Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir)));
            continue;
        }
        match reply["outcome"].as_str() {
            Some("committed") => {
                s.intent = None;
                s.base = Some(hash(desired));
                s.pending_activation = reply["activation"] == "pending_activation";
                l.live.stores.insert(j.id.clone(), s);
                l.live.retired_store_keys.remove(&j.id);
                outcomes.push(Ok(()));
            }
            Some("not_committed") => {
                s.intent = None;
                l.live.stores.insert(j.id.clone(), s);
                outcomes.push(Err(err("E_STORE_NOT_COMMITTED", &j.dir)));
            }
            _ => {
                outcomes.push(Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir)));
            }
        }
    }
    h.save(l)?;
    Ok(outcomes)
}
pub(super) fn commit(j: &Job, h: &Host<'_>, l: &mut Ledger) -> R<()> {
    let mut s = l.live.stores.get(&j.id).cloned().unwrap_or_default();
    let r = read(j, h, &s).map_err(|e| {
        if s.unresolved() {
            err("E_STORE_OUTCOME_UNKNOWN", &j.dir)
        } else {
            e
        }
    })?;
    let (decision, evidence) = decide(j, &s, &r, h.e.prefer_repo);
    if decision != j.decision || evidence != j.evidence {
        return Err(err("E_PLAN_CHANGED", &j.dir));
    }
    let (key, desired) = payload(j);
    let goal = hash(desired);
    s.confirmed = None;
    match decision {
        "ok" | "pending_activation" => return Ok(()),
        "repair_committed" => {
            s.base = s.intent.take().map(|i| i.desired);
            s.pending_activation = r.pending;
        }
        "record" => {
            s.base = Some(goal.clone());
            s.pending_activation = r.pending;
        }
        "replan" => {
            s.intent = None;
            if j.requested_address_digest.is_some() && s.base.is_none() {
                l.live.plugin_claims.remove(&j.id);
                l.live.prune_meta.remove(&j.id);
            }
        }
        "retry" | "apply" => {
            let id = if let Some(i) = &s.intent {
                i.op_id.clone()
            } else {
                next_id(l, &j.id)?
            };
            s.intent = Some(Intent {
                op_id: id.clone(),
                expected: r.hash.clone(),
                desired: goal.clone(),
                action_digest: j.action_digest.clone(),
                auth_digest: j.auth_digest.clone(),
                binding: Some(Binding {
                    address_digest: address(j),
                    claims_digest: hash(&json!(j.claims)),
                    meta: removal::Meta::capture(j),
                }),
            });
            l.live.stores.insert(j.id.clone(), s.clone());
            h.save(l)?;
            let resp = h
                .call(
                    j,
                    "apply_batch",
                    json!({"items":[{"key":key,"expected":r.value,"op_id":id,"value":desired}]}),
                )
                .map_err(|_| err("E_STORE_OUTCOME_UNKNOWN", &j.dir))?;
            let reply = item(&resp, key)
                .filter(|v| v["op_id"] == id)
                .ok_or_else(|| err("E_STORE_OUTCOME_UNKNOWN", &j.dir))?;
            match reply["outcome"].as_str() {
                Some("committed") => {
                    s.intent = None;
                    s.base = Some(goal.clone());
                    s.pending_activation = reply["activation"] == "pending_activation";
                }
                Some("not_committed") => {
                    s.intent = None;
                    l.live.stores.insert(j.id.clone(), s);
                    h.save(l)?;
                    return Err(err("E_STORE_NOT_COMMITTED", &j.dir));
                }
                _ => return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir)),
            }
        }
        _ => return Err(err("E_PLAN_CHANGED", &j.dir)),
    };
    let replan = decision == "replan"
        || decision == "repair_committed"
            && (j.requested_address_digest.is_some()
                || s.base.as_ref() != Some(&goal)
                || (!r.pending && r.hash.as_ref() != Some(&goal)));
    l.live.stores.insert(j.id.clone(), s);
    l.live.retired_store_keys.remove(&j.id);
    h.save(l)?;
    if replan {
        return Err(err("E_REPLAN", &j.dir));
    };
    Ok(())
}
