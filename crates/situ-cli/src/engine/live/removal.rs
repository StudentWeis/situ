use super::*;
/// Retain only public addressing information. Never copy arbitrary plugin params or a store's
/// value to the ledger just to make a future cleanup possible.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Meta {
    plugin: String,
    dir: PathBuf,
    stage: String,
    params: Option<Value>,
    key: Option<String>,
    action_digest: String,
    auth_digest: String,
}
impl Meta {
    pub(super) fn capture(j: &Job) -> Self {
        let mut params = serde_json::Map::new();
        let mut addressable = true;
        for (k, v) in j.params.as_object().into_iter().flatten() {
            if matches!(j.plugin.as_str(), "launchd" | "systemd-user" | "win-task") {
                let public = match k.as_str() {
                    "name" | "path" => v.as_str().is_some_and(|s| !s.is_empty()),
                    "enabled" if j.plugin == "systemd-user" => v.is_boolean(),
                    "ensure_running" if j.plugin == "launchd" => v.is_boolean(),
                    "program_arguments" if j.plugin == "launchd" => v
                        .as_array()
                        .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string)),
                    _ => false,
                };
                if public {
                    params.insert(k.clone(), v.clone());
                } else {
                    addressable = false;
                }
            } else if j.plugin == "exec" && j.params.get("cleanup").is_some() {
                let public = matches!(
                    k.as_str(),
                    "check"
                        | "precheck"
                        | "apply"
                        | "cleanup"
                        | "cwd"
                        | "claims"
                        | "timeout_ms"
                        | "synchronous"
                        | "batch"
                        | "pending_exit_codes"
                );
                if public {
                    params.insert(k.clone(), v.clone());
                } else {
                    addressable = false;
                }
            } else if let Some(s) = v.as_str()
                && (j.claims.iter().any(|c| {
                    c.path() == Some(situ_lua::plugin_path(s).as_ref())
                        || matches!(c,Claim::Service(name) if name==s)
                }) || matches!(
                    (j.plugin.as_str(), k.as_str()),
                    ("macos-defaults", "domain") | ("win-reg" | "dconf", "path")
                ))
            {
                params.insert(k.clone(), v.clone());
            } else {
                addressable = false;
            }
        }
        Self {
            plugin: j.plugin.clone(),
            dir: j.dir.clone(),
            stage: j.stage.clone(),
            action_digest: j.action_digest.clone(),
            auth_digest: j.auth_digest.clone(),
            key: match &j.task {
                Task::Store { key, .. } => Some(key.clone()),
                _ => None,
            },
            params: addressable.then_some(Value::Object(params)),
        }
    }
    pub(super) fn job(&self, id: &str, claims: &[Claim], e: &Env) -> R<Job> {
        if !self.dir.starts_with(&e.repo) {
            return Err(err("E_MANIFEST_ESCAPE", &self.dir));
        }
        Ok(Job {
            id: id.into(),
            plugin: self.plugin.clone(),
            stage: self.stage.clone(),
            params: self
                .params
                .clone()
                .ok_or_else(|| err("E_CLEANUP_METADATA", &self.dir))?,
            dir: self.dir.clone(),
            task: if let Some(k) = &self.key {
                Task::Store {
                    key: k.clone(),
                    desired: Value::Null,
                }
            } else {
                Task::Effect {
                    mode: Mode::Probe,
                    policy: Policy::Block,
                    watch: vec![],
                    version: None,
                }
            },
            claims: claims.to_vec(),
            input_hash: String::new(),
            requested_address_digest: None,
            action_digest: self.action_digest.clone(),
            auth_digest: self.auth_digest.clone(),
            decision: "prune",
            evidence: Value::Null,
            dependencies: vec![],
            conflicts: vec![],
            declaration: Value::Null,
        })
    }
}
#[derive(Serialize)]
pub(super) struct Remove {
    pub id: String,
    pub stage: String,
    action: &'static str,
    claims: Vec<Claim>,
    evidence: Value,
    #[serde(skip)]
    job: Option<Job>,
}
fn read(j: &Job, h: &Host<'_>, l: &Ledger) -> R<(&'static str, Value)> {
    let desc = h.call(j, "describe", json!({}))?;
    if plan::resolve_claims(j, h.e, &desc)? != j.claims {
        return Err(err("E_CLAIM_CHANGED", &j.dir));
    }
    let op = l.live.cleanup_intents.get(&j.id);
    let confirmed = op.and_then(|op_id| {
        let expected = cleanup_intent_digest(&j.id, op_id);
        l.live
            .cleanup_confirmed
            .get(&j.id)
            .filter(|(d, _)| *d == expected)
            .map(|(_, committed)| *committed)
    });
    match &j.task {
        Task::Store { key, .. } => {
            if desc["capabilities"]["unset"] != true {
                return Err(err("E_STORE_UNSET", &j.dir));
            }
            let s = l
                .live
                .stores
                .get(&j.id)
                .ok_or_else(|| err("E_UNBASELINED", &j.dir))?;
            if s.unresolved() {
                return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir));
            }
            let req = json!({"items":[{"key":key,"op_id":op}]});
            let r = h.call(j, "read_batch", req)?;
            let it = store::item(&r, key).ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
            let value = it
                .get("value")
                .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
            if it["activation"] != "active" {
                return Err(err("E_PENDING_ACTIVATION", &j.dir));
            }
            let ev = json!({"local":(!value.is_null()).then(||hash(value)),"base":s.base,"op_id":op,"confirmed":confirmed});
            if let Some(op) = op {
                match confirmed {
                    Some(true) => {
                        if value.is_null() {
                            return Ok(("release", ev));
                        }
                        return Err(err("E_LOCAL_DRIFT", &j.dir));
                    }
                    Some(false) => {
                        // Operator confirmed prior cleanup did not commit; allow re-evaluating below.
                    }
                    None => {
                        if &it["op_id"] != op
                            || !matches!(
                                it["outcome"].as_str(),
                                Some("committed" | "not_committed")
                            )
                        {
                            return Err(err("E_CLEANUP_OUTCOME_UNKNOWN", &j.dir));
                        }
                        if it["outcome"] == "committed" && !value.is_null() {
                            return Err(err("E_LOCAL_DRIFT", &j.dir));
                        }
                    }
                }
            }
            if value.is_null() {
                Ok(("release", ev))
            } else if Some(hash(value)) == s.base {
                Ok(("prune", ev))
            } else {
                Err(err("E_LOCAL_DRIFT", &j.dir))
            }
        }
        Task::Effect { .. } => {
            let s = l
                .live
                .runtime
                .get(&j.id)
                .ok_or_else(|| err("E_UNBASELINED", &j.dir))?;
            if s.attempt().is_some() {
                return Err(err("E_EFFECT_OUTCOME_UNKNOWN", &j.dir));
            }
            if op.is_some() {
                match confirmed {
                    Some(true) => {
                        return Ok(("release", json!({"base":hash(&json!(s)),"confirmed":true})));
                    }
                    Some(false) => {}
                    None => return Err(err("E_CLEANUP_OUTCOME_UNKNOWN", &j.dir)),
                }
            }
            let resp=h.call(j,"inspect",json!({"cleanup":true,"in_progress":false,"pending_dispatches":[],"receipt":s.receipt()}))?;
            if resp["status"] != "ok" {
                return Err(err("E_CLEANUP_DRIFT", &j.dir));
            }
            Ok((
                "cleanup",
                json!({"base":hash(&json!(s)),"confirmed":confirmed}),
            ))
        }
    }
}
pub(super) fn digest_receipt(id: &str, l: &Ledger) -> String {
    hash(&json!([
        id,
        l.live.plugin_claims.get(id),
        l.live.stores.get(id),
        l.live.runtime.get(id),
        l.live.prune_meta.get(id),
        l.live.cleanup_intents.get(id)
    ]))
}
pub(in crate::engine) fn abandon_orphan(
    e: &Env,
    r: &Root,
    l: &mut Ledger,
    id: &str,
    expected: &str,
) -> R<()> {
    if e.temporary || !l.live.plugin_claims.contains_key(id) || expected != digest_receipt(id, l) {
        return Err(err("E_INTENT_CHANGED", &e.repo));
    }
    let (jobs, active) = plan::jobs(e, r, Some(l), &[])?;
    if jobs.iter().any(|j| j.id == id)
        || id
            .split('/')
            .next()
            .is_some_and(|u| r.units.contains_key(u) && !active.contains(u))
    {
        return Err(err("E_NOT_ORPHAN", &e.repo));
    }
    // Giving up ownership is not evidence that an earlier dispatch has stopped.
    if l.live.cleanup_intents.contains_key(id)
        || l.live
            .runtime
            .get(id)
            .and_then(runtime::State::attempt)
            .is_some()
        || l.live.stores.get(id).is_some_and(store::State::unresolved)
    {
        return Err(err("E_OUTCOME_UNKNOWN", &e.repo));
    }
    l.live.stores.remove(id);
    l.live.retired_store_keys.remove(id);
    l.live.runtime.remove(id);
    l.live.plugin_claims.remove(id);
    l.live.prune_meta.remove(id);
    save(e, &r.repo_id, l)
}
pub(super) fn prepare(id: &str, claims: &[Claim], e: &Env, r: &Root, l: &Ledger) -> R<Remove> {
    let mut rem = Remove {
        id: id.into(),
        stage: "files".into(),
        action: "abandon",
        claims: claims.to_vec(),
        evidence: Value::Null,
        job: None,
    };
    if l.live
        .runtime
        .get(id)
        .and_then(runtime::State::attempt)
        .is_some()
    {
        return Err(err("E_EFFECT_OUTCOME_UNKNOWN", &e.repo));
    }
    if l.live.stores.get(id).is_some_and(store::State::unresolved) {
        return Err(err("E_STORE_OUTCOME_UNKNOWN", &e.repo));
    }
    if let Some(m) = l.live.prune_meta.get(id) {
        let j = m.job(id, claims, e)?;
        let h = Host::new(e, r, &j)?;
        h.check(&j)?;
        (rem.action, rem.evidence) = read(&j, &h, l)?;
        rem.stage = m.stage.clone();
        rem.job = Some(j);
    }
    Ok(rem)
}
impl Remove {
    pub(super) fn commit(&self, e: &Env, r: &Root, l: &mut Ledger) -> R<()> {
        if let Some(j) = &self.job {
            let h = Host::new(e, r, j)?;
            h.check(j)?;
            let (action, ev) = read(j, &h, l)?;
            if self.action != action || self.evidence != ev {
                return Err(err("E_PLAN_CHANGED", &j.dir));
            }
            if action != "release" {
                let id = next_id(l, &j.id)?;
                let (method, req) = match &j.task {
                    Task::Store { key, .. } => {
                        let before = h.call(j, "read_batch", json!({"items":[{"key":key}]}))?;
                        let v = store::item(&before, key)
                            .and_then(|s| s.get("value"))
                            .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?;
                        if json!(hash(v)) != ev["local"] {
                            return Err(err("E_TARGET_CHANGED", &j.dir));
                        }
                        (
                            "apply_batch",
                            json!({"items":[{"key":key,"op_id":id,"expected":v,"value":null}]}),
                        )
                    }
                    Task::Effect { .. } => (
                        "cleanup",
                        json!({"attempt_id":id,"receipt":l.live.runtime.get(&j.id).map(runtime::State::receipt)}),
                    ),
                };
                l.live.cleanup_intents.insert(j.id.clone(), id.clone());
                h.save(l)?;
                let reply = h.call(j, method, req)?;
                match &j.task {
                    Task::Store { key, .. } => {
                        let i = store::item(&reply, key)
                            .ok_or_else(|| err("E_STORE_OUTCOME_UNKNOWN", &j.dir))?;
                        if i["op_id"] != id
                            || i["outcome"] != "committed"
                            || i["activation"] != "active"
                        {
                            return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir));
                        }
                    }
                    Task::Effect { .. } => {
                        if reply["committed"] != true || reply["settled"] != true {
                            return Err(err("E_EFFECT_OUTCOME_UNKNOWN", &j.dir));
                        }
                    }
                }
            }
        }
        l.live.cleanup_intents.remove(&self.id);
        l.live.cleanup_confirmed.remove(&self.id);
        l.live.prune_meta.remove(&self.id);
        let removed_store = l.live.stores.remove(&self.id);
        if self.action == "abandon"
            && let Some(old) = removed_store
        {
            l.live
                .retired_store_keys
                .insert(self.id.clone(), old.base.unwrap_or_default());
        } else {
            l.live.retired_store_keys.remove(&self.id);
        }
        l.live.runtime.remove(&self.id);
        l.live.plugin_claims.remove(&self.id);
        save(e, &r.repo_id, l)
    }
}
