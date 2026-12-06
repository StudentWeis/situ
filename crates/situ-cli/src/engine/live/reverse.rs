use super::*;
use toml_edit::{DocumentMut, Item};
struct Change {
    id: String,
    index: usize,
    key: String,
    declared: Value,
    local: Value,
    claims: Vec<Claim>,
    rewrite: bool,
}
#[derive(Default)]
pub(in crate::engine) struct Reverse {
    pub(in crate::engine) atoms: Vec<Value>,
    pub(in crate::engine) blocked: Vec<Value>,
    pub(in crate::engine) diffs: Vec<Value>,
    changes: BTreeMap<PathBuf, Vec<Change>>,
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
            let item = s
                .get_mut("values")
                .and_then(|v| v.get_mut(&c.key))
                .ok_or_else(fail)?;
            let literal = item.as_value_mut().ok_or_else(fail)?;
            let old: toml::Table = toml::from_str(&format!("x = {literal}")).map_err(|_| fail())?;
            if json!(old["x"]) != c.declared {
                return Err(err("E_MANIFEST_CHANGED", path));
            }
            let table = literal.as_inline_table_mut().ok_or_else(fail)?;
            let slot = table.get_mut("value").ok_or_else(fail)?;
            let mut new = serde::Serialize::serialize(
                &c.local["value"],
                toml_edit::ser::ValueSerializer::new(),
            )
            .map_err(|_| fail())?;
            let check: toml::Table = toml::from_str(&format!("x = {new}")).map_err(|_| fail())?;
            if json!(check["x"]) != c.local["value"] {
                return Err(fail());
            }
            *new.decor_mut() = slot.decor().clone();
            *slot = new;
            changed = true;
        }
        Ok(changed)
    }
    pub(in crate::engine) fn record(&self, path: &Path, l: &mut Ledger) {
        for c in self.changes.get(path).into_iter().flatten() {
            let state = l.live.stores.entry(c.id.clone()).or_default();
            state.base = Some(hash(&c.local));
            state.pending_activation = false;
            l.live.plugin_claims.insert(c.id.clone(), c.claims.clone());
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
fn init<'a>(e: &'a Env, r: &'a Root, j: &mut Job) -> R<Host<'a>> {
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
    Ok(h)
}
pub(in crate::engine) fn watch_targets(
    e: &Env,
    r: &Root,
    l: &Ledger,
    selection: &[String],
) -> R<Vec<Value>> {
    let mut targets = vec![];
    for mut j in stores(e, r, l, selection)? {
        let h = init(e, r, &mut j)?;
        let t = h.call(&j, "watch_targets", json!({}))?;
        targets.extend(
            t.as_array()
                .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?
                .iter()
                .cloned(),
        );
    }
    Ok(targets)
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
        if matches!(j.plugin.as_str(), "macos-defaults" | "dconf" | "win-reg")
            && l.live.stores.get(&j.id).is_none_or(|s| !s.unresolved())
        {
            groups
                .entry((plan::owner(&j.id), j.params.to_string()))
                .or_default()
                .push(j);
        }
    }
    for group in groups.into_values() {
        if group.len() > 1
            && let Ok(h) = Host::new(e, r, group[0])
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
            let h = init(e, r, &mut j)?;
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
            if j.claims.iter().any(|c| {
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
            }) {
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
                declared: desired.clone(),
                local: obs.value,
                claims: j.claims.clone(),
                rewrite,
            });
            Ok(())
        };
        if let Err(Diagnostic(code, file, _, _)) = collect() {
            out.blocked.push(json!({"id":j.id,"code":code,"file":file}));
        }
    }
    Ok(out)
}
