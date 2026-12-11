use super::*;
use toml_edit::{DocumentMut, Item};
struct Change {
    id: String,
    index: usize,
    key: String,
    declared: Option<Value>,
    local: Value,
    claims: Vec<Claim>,
    rewrite: bool,
    prefer_shorthand: bool,
}
#[derive(Default)]
pub(in crate::engine) struct Reverse {
    pub(in crate::engine) atoms: Vec<Value>,
    pub(in crate::engine) blocked: Vec<Value>,
    pub(in crate::engine) diffs: Vec<Value>,
    changes: BTreeMap<PathBuf, Vec<Change>>,
    retired_seen: Vec<(String, BTreeSet<String>)>,
}

fn serialize_typed_value(typed: &Value, prefer_shorthand: bool) -> Option<toml_edit::Value> {
    if prefer_shorthand && let Some(plain) = from_typed_shorthand(typed) {
        let encoded =
            serde::Serialize::serialize(&plain, toml_edit::ser::ValueSerializer::new()).ok()?;
        let check: toml::Table = toml::from_str(&format!("x = {encoded}")).ok()?;
        if normalize_store_value(&json!(check["x"])).0 == *typed {
            return Some(encoded);
        }
    }
    let kind = typed.get("type")?.as_str()?;
    let mut table = toml_edit::InlineTable::new();
    table.insert("type", toml_edit::Value::from(kind));
    if let Some(val) = typed.get("value") {
        let encoded =
            serde::Serialize::serialize(val, toml_edit::ser::ValueSerializer::new()).ok()?;
        table.insert("value", encoded);
    }
    let val = toml_edit::Value::InlineTable(table);
    let check: toml::Table = toml::from_str(&format!("x = {val}")).ok()?;
    if json!(check["x"]) == *typed {
        Some(val)
    } else {
        None
    }
}

impl Reverse {
    pub(in crate::engine) fn paths(&self) -> Vec<PathBuf> {
        self.changes.keys().cloned().collect()
    }
    pub(in crate::engine) fn edit(&self, path: &Path, doc: &mut DocumentMut) -> R<bool> {
        let mut changed = false;
        for c in self
            .changes
            .get(path)
            .into_iter()
            .flatten()
            .filter(|c| c.rewrite)
        {
            let fail = || err("E_PULL_LOSSY", path);
            let s = doc
                .get_mut("stores")
                .and_then(Item::as_array_of_tables_mut)
                .and_then(|s| s.get_mut(c.index))
                .ok_or_else(fail)?;
            if let Some(declared) = &c.declared {
                let item = s
                    .get_mut("values")
                    .and_then(|v| v.get_mut(&c.key))
                    .ok_or_else(fail)?;
                let literal = item.as_value_mut().ok_or_else(fail)?;
                let old: toml::Table =
                    toml::from_str(&format!("x = {literal}")).map_err(|_| fail())?;
                let (old_norm, was_shorthand) = normalize_store_value(&json!(old["x"]));
                if old_norm != *declared {
                    return Err(err("E_MANIFEST_CHANGED", path));
                }
                if was_shorthand {
                    let plain = from_typed_shorthand(&c.local).ok_or_else(fail)?;
                    let mut new =
                        serde::Serialize::serialize(&plain, toml_edit::ser::ValueSerializer::new())
                            .map_err(|_| fail())?;
                    let check: toml::Table =
                        toml::from_str(&format!("x = {new}")).map_err(|_| fail())?;
                    if normalize_store_value(&json!(check["x"])).0 != c.local {
                        return Err(fail());
                    }
                    *new.decor_mut() = literal.decor().clone();
                    *literal = new;
                } else {
                    let table = literal.as_inline_table_mut().ok_or_else(fail)?;
                    let slot = table.get_mut("value").ok_or_else(fail)?;
                    let mut new = serde::Serialize::serialize(
                        &c.local["value"],
                        toml_edit::ser::ValueSerializer::new(),
                    )
                    .map_err(|_| fail())?;
                    let check: toml::Table =
                        toml::from_str(&format!("x = {new}")).map_err(|_| fail())?;
                    if json!(check["x"]) != c.local["value"] {
                        return Err(fail());
                    }
                    *new.decor_mut() = slot.decor().clone();
                    *slot = new;
                }
                changed = true;
            } else {
                if s.get("values").is_none() {
                    s.insert("values", Item::Table(toml_edit::Table::new()));
                }
                let values = s
                    .get_mut("values")
                    .and_then(Item::as_table_like_mut)
                    .ok_or_else(fail)?;
                if values.contains_key(&c.key) {
                    return Err(err("E_MANIFEST_CHANGED", path));
                }
                let new = serialize_typed_value(&c.local, c.prefer_shorthand).ok_or_else(fail)?;
                values.insert(&c.key, Item::Value(new));
                changed = true;
            }
        }
        Ok(changed)
    }
    pub(in crate::engine) fn record(&self, path: &Path, l: &mut Ledger) {
        for c in self.changes.get(path).into_iter().flatten() {
            let state = l.live.stores.entry(c.id.clone()).or_default();
            state.base = Some(hash(&c.local));
            state.pending_activation = false;
            l.live.retired_store_keys.remove(&c.id);
            l.live.plugin_claims.insert(c.id.clone(), c.claims.clone());
        }
        for (prefix, seen) in &self.retired_seen {
            l.live
                .retired_store_keys
                .retain(|id, _| !id.starts_with(prefix) || seen.contains(id));
        }
    }
}
fn stores(e: &Env, r: &Root, l: &Ledger, selection: &[String]) -> R<impl Iterator<Item = Job>> {
    Ok(plan::jobs(e, r, Some(l), selection)?
        .0
        .into_iter()
        .filter(|j| {
            matches!(j.task, Task::Store { .. })
                && j.declaration["direction"] == "two_way"
                && e.only.as_ref().is_none_or(|id| id == &j.id)
        }))
}
fn init<'a>(e: &'a Env, r: &'a Root, j: &mut Job) -> R<(Host<'a>, Value)> {
    let h = Host::new(e, r, j)?;
    j.action_digest = h.action.clone();
    j.auth_digest = h.auth.clone();
    let desc = h.call(j, "describe", json!({}))?;
    let caps = &desc["capabilities"];
    if let Some(schema) = desc.get("params_schema") {
        schema::validate(schema, &j.params, &j.dir)?;
    }
    if caps["pull"] != true || caps["read"] != true {
        return Err(err("E_STORE_PULL", &j.dir));
    }
    j.claims = plan::resolve_claims(j, e, &desc)?;
    Ok((h, desc))
}
pub(in crate::engine) fn watch_targets(
    e: &Env,
    r: &Root,
    l: &Ledger,
    selection: &[String],
) -> R<Vec<Value>> {
    let mut targets = vec![];
    let mut seen_stores = BTreeSet::new();
    for mut j in stores(e, r, l, selection)? {
        if !e.isolated && !seen_stores.insert(plan::owner(&j.id).to_owned()) {
            continue;
        }
        let (h, _) = init(e, r, &mut j)?;
        let t = h.call(&j, "watch_targets", json!({}))?;
        for item in t
            .as_array()
            .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?
        {
            if !targets.contains(item) {
                targets.push(item.clone());
            }
        }
    }
    for ds in plan::two_way_stores(e, r, l, selection)? {
        let store_owner = format!("{}/store/{}", ds.unit, ds.name);
        if !ds.declared_keys.is_empty() || seen_stores.contains(&store_owner) {
            continue;
        }
        let mut probe = Job {
            id: store_owner,
            plugin: ds.plugin,
            stage: "stores".into(),
            action_digest: String::new(),
            auth_digest: String::new(),
            claims: vec![],
            input_hash: String::new(),
            requested_address_digest: None,
            params: ds.params,
            dir: ds.dir,
            dependencies: vec![],
            conflicts: vec![],
            declaration: Value::Null,
            task: Task::Store {
                key: String::new(),
                desired: Value::Null,
            },
            decision: "unplanned",
            evidence: Value::Null,
        };
        let (h, _) = init(e, r, &mut probe)?;
        let t = h.call(&probe, "watch_targets", json!({}))?;
        for item in t
            .as_array()
            .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &probe.dir))?
        {
            if !targets.contains(item) {
                targets.push(item.clone());
            }
        }
    }
    Ok(targets)
}

fn check_claim_conflicts(j: &Job, r: &Root, others: &BTreeMap<String, Ledger>) -> bool {
    j.claims.iter().any(|c| {
        others.iter().any(|(id, l)| {
            l.files
                .keys()
                .chain(l.shared.keys())
                .any(|p| c.conflicts(&Claim::File(p.clone())))
                || l.live.plugin_claims.iter().any(|(i, cs)| {
                    (*id != r.repo_id || plan::owner(i) != plan::owner(&j.id))
                        && cs.iter().any(|b| c.conflicts(b))
                })
        })
    })
}

pub(in crate::engine) fn reverse(
    e: &Env,
    r: &Root,
    l: &Ledger,
    selection: &[String],
    only: bool,
) -> R<Reverse> {
    let mut out = Reverse::default();
    let others = ledgers(e)?;
    let all_jobs: Vec<Job> = stores(e, r, l, selection)?.collect();
    let mut prefetched: BTreeMap<String, store::Read> = BTreeMap::new();
    let mut groups: BTreeMap<(&str, String), Vec<&Job>> = BTreeMap::new();
    for j in &all_jobs {
        if l.live.stores.get(&j.id).is_none_or(|s| !s.unresolved()) {
            groups
                .entry((plan::owner(&j.id), j.params.to_string()))
                .or_default()
                .push(j);
        }
    }
    for group in groups.into_values() {
        if group.len() > 1
            && let Ok(h) = Host::new(e, r, group[0])
            && let Ok(desc) = h.call(group[0], "describe", json!({}))
            && desc["capabilities"]["batch"] == true
            && desc["kind"].as_str().is_none_or(|k| k == "store")
            && schema::validate(&desc["params_schema"], &group[0].params, &group[0].dir).is_ok()
            && let Ok(batch) = store::read_many(&group, &h, l)
        {
            prefetched.extend(batch);
        }
    }
    for mut j in all_jobs {
        let mut collect = || -> R<()> {
            let state = l.live.stores.get(&j.id).cloned().unwrap_or_default();
            if state.unresolved() {
                return Err(err("E_STORE_OUTCOME_UNKNOWN", &j.dir));
            }
            let (h, _) = init(e, r, &mut j)?;
            let obs = match prefetched.remove(&j.id) {
                Some(r) => r,
                None => store::read(&j, &h, &state)?,
            };
            if obs.pending || state.pending_activation {
                return Err(err("E_PENDING_ACTIVATION", &j.dir));
            }
            let Task::Store { key, desired } = &j.task else {
                unreachable!()
            };
            let d = hash(desired);
            let rewrite = match compare(&d, state.base.as_ref(), obs.hash.as_ref()) {
                Difference::Equal { repair_base: true } if !only => false,
                Difference::LocalDrift => true,
                Difference::Conflict | Difference::Unbaselined if e.prefer_local && !only => true,
                Difference::Conflict => return Err(err("E_CONFLICT", &j.dir)),
                Difference::Unbaselined => return Err(err("E_UNBASELINED", &j.dir)),
                _ => return Ok(()),
            };
            if rewrite
                && (obs.value.is_null()
                    || obs.value["type"] != desired["type"]
                    || obs.value["type"] == "null"
                    || obs.value.to_string().contains("${")
                    || j.declaration["reversible"] != true)
            {
                return Err(err("E_PULL_LOSSY", &j.dir));
            }
            let constraint: Constraint =
                serde_json::from_value(j.declaration["constraint"].clone())
                    .map_err(|_| err("E_STORE_CONSTRAINT", &j.dir))?;
            if !constraint.allows(&obs.value) {
                return Err(err("E_STORE_CONSTRAINT", &j.dir));
            }
            if check_claim_conflicts(&j, r, &others) {
                return Err(err("E_OWNER_CONFLICT", &j.dir));
            }
            let path = j.dir.join("unit.toml");
            out.atoms.push(json!({"id":j.id,"manifest":path,"unit":j.id.split('/').next(),"base":state.base,"local":obs.hash,"repo":d,"action":if rewrite{"pull"}else{"record"},"claims":j.claims,"action_digest":j.action_digest,"auth_digest":j.auth_digest}));
            if rewrite {
                if j.declaration["sensitive"] == true {
                    out.diffs.push(json!({"id": j.id, "redacted": true}));
                } else {
                    out.diffs.push(json!({
                        "id": j.id,
                        "key": key,
                        "manifest": path,
                        "repo_value": desired,
                        "local_value": obs.value
                    }));
                }
            }
            out.changes.entry(path).or_default().push(Change {
                id: j.id.clone(),
                index: j.declaration["index"]
                    .as_u64()
                    .ok_or_else(|| err("E_MANIFEST_INVALID", &j.dir))?
                    as usize,
                key: key.clone(),
                declared: Some(desired.clone()),
                local: obs.value,
                claims: j.claims.clone(),
                rewrite,
                prefer_shorthand: false,
            });
            Ok(())
        };
        if let Err(Diagnostic(code, file, _, _)) = collect() {
            out.blocked.push(json!({"id":j.id,"code":code,"file":file}));
        }
    }

    for ds in plan::two_way_stores(e, r, l, selection)? {
        if !matches!(ds.pull_new_keys, PullNewKeys::Discover) {
            continue;
        }
        let store_owner = format!("{}/store/{}", ds.unit, ds.name);
        let prefix = format!("{store_owner}/");
        if e.only
            .as_ref()
            .is_some_and(|only| !only.starts_with(&prefix))
        {
            continue;
        }
        let mut probe = Job {
            id: store_owner.clone(),
            plugin: ds.plugin.clone(),
            stage: "stores".into(),
            action_digest: String::new(),
            auth_digest: String::new(),
            claims: vec![],
            input_hash: String::new(),
            requested_address_digest: None,
            params: ds.params.clone(),
            dir: ds.dir.clone(),
            dependencies: vec![],
            conflicts: vec![],
            declaration: Value::Null,
            task: Task::Store {
                key: String::new(),
                desired: Value::Null,
            },
            decision: "unplanned",
            evidence: Value::Null,
        };
        let discovered = (|| -> R<(Host<'_>, Value, Vec<Value>)> {
            let (h, desc) = init(e, r, &mut probe)?;
            if desc["capabilities"]["discover"] != true {
                return Err(err("E_STORE_DISCOVER", &ds.dir));
            }
            let declared_list: Vec<&String> = ds.declared_keys.iter().collect();
            let resp = h.call(&probe, "discover", json!({"declared_keys": declared_list}))?;
            let items = resp["items"]
                .as_array()
                .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &ds.dir))?
                .clone();
            Ok((h, desc, items))
        })();
        let (_h, desc, items) = match discovered {
            Ok(v) => v,
            Err(Diagnostic(code, file, _, _)) => {
                out.blocked
                    .push(json!({"id": store_owner, "code": code, "file": file}));
                continue;
            }
        };
        let mut seen_ids = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();
        let path = ds.dir.join("unit.toml");
        for item in items {
            let key = match item.get("key").and_then(Value::as_str) {
                Some(k) if !k.is_empty() && !k.contains('\0') => k.to_owned(),
                _ => {
                    out.blocked.push(
                        json!({"id": store_owner, "code": "E_PLUGIN_PROTOCOL", "file": &ds.dir}),
                    );
                    continue;
                }
            };
            if !seen_keys.insert(key.clone()) {
                out.blocked
                    .push(json!({"id": store_owner, "code": "E_PLUGIN_PROTOCOL", "file": &ds.dir}));
                continue;
            }
            if ds.declared_keys.contains(&key) {
                continue;
            }
            let atom_id = format!("{prefix}{}", digest(key.as_bytes()));
            seen_ids.insert(atom_id.clone());
            if e.only.as_ref().is_some_and(|only| only != &atom_id) {
                continue;
            }
            if l.live.stores.contains_key(&atom_id)
                || l.live.retired_store_keys.contains_key(&atom_id)
            {
                continue;
            }
            if ds
                .allowed_keys
                .as_ref()
                .is_some_and(|keys| !keys.contains(&key))
            {
                continue;
            }
            let mut collect_discovered = || -> R<()> {
                let activation = item.get("activation").and_then(Value::as_str);
                if !matches!(activation, None | Some("active" | "pending_activation")) {
                    return Err(err("E_PLUGIN_PROTOCOL", &ds.dir));
                }
                if activation == Some("pending_activation") {
                    return Err(err("E_PENDING_ACTIVATION", &ds.dir));
                }
                let val = item
                    .get("value")
                    .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &ds.dir))?;
                if serde_json::from_value::<situ_protocol::TypedValue>(val.clone()).is_err() {
                    return Err(err("E_PLUGIN_PROTOCOL", &ds.dir));
                }
                if val.is_null() || val["type"] == "null" || val.to_string().contains("${") {
                    return Err(err("E_PULL_LOSSY", &ds.dir));
                }
                if let Some(constraint) = ds.constraints.get(&key)
                    && !constraint.allows(val)
                {
                    return Err(err("E_STORE_CONSTRAINT", &ds.dir));
                }
                let mut key_job = Job {
                    id: atom_id.clone(),
                    plugin: ds.plugin.clone(),
                    stage: "stores".into(),
                    action_digest: probe.action_digest.clone(),
                    auth_digest: probe.auth_digest.clone(),
                    claims: vec![],
                    input_hash: String::new(),
                    requested_address_digest: None,
                    params: ds.params.clone(),
                    dir: ds.dir.clone(),
                    dependencies: vec![],
                    conflicts: vec![],
                    declaration: Value::Null,
                    task: Task::Store {
                        key: key.clone(),
                        desired: val.clone(),
                    },
                    decision: "unplanned",
                    evidence: Value::Null,
                };
                key_job.claims = plan::resolve_claims(&key_job, e, &desc)?;
                if check_claim_conflicts(&key_job, r, &others) {
                    return Err(err("E_OWNER_CONFLICT", &ds.dir));
                }
                let local_hash = hash(val);
                out.atoms.push(json!({
                    "id": atom_id,
                    "manifest": path,
                    "unit": ds.unit,
                    "base": Value::Null,
                    "local": local_hash,
                    "repo": Value::Null,
                    "action": "pull",
                    "discovered": true,
                    "claims": key_job.claims,
                    "action_digest": key_job.action_digest,
                    "auth_digest": key_job.auth_digest,
                }));
                if ds.sensitive {
                    out.diffs.push(json!({"id": atom_id, "redacted": true}));
                } else {
                    out.diffs.push(json!({
                        "id": atom_id,
                        "key": key,
                        "manifest": path,
                        "repo_value": Value::Null,
                        "local_value": val,
                    }));
                }
                out.changes.entry(path.clone()).or_default().push(Change {
                    id: atom_id.clone(),
                    index: ds.index,
                    key: key.clone(),
                    declared: None,
                    local: val.clone(),
                    claims: key_job.claims,
                    rewrite: true,
                    prefer_shorthand: ds.prefer_shorthand,
                });
                Ok(())
            };
            if let Err(Diagnostic(code, file, _, _)) = collect_discovered() {
                out.blocked
                    .push(json!({"id": atom_id, "code": code, "file": file}));
            }
        }
        if e.only.is_none() {
            out.retired_seen.push((prefix, seen_ids));
        }
    }
    Ok(out)
}
