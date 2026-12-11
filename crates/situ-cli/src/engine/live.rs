//! Live-only plugin planning. Static CLI paths deserialize declarations but never enter here.
use super::*;
use schemars::JsonSchema;
mod dispatch;
mod plan;
pub(super) use plan::{preflight, trust};

pub(super) fn check_file_claims(
    path: &Path,
    l: &Ledger,
    others: &BTreeMap<String, Ledger>,
) -> R<()> {
    let file = Claim::File(path.to_owned());
    if std::iter::once(l)
        .chain(others.values())
        .flat_map(|l| l.live.plugin_claims.values().flatten())
        .any(|c| c.conflicts(&file))
    {
        return Err(err("E_OWNER_CONFLICT", path));
    }
    Ok(())
}
mod reverse;
pub(super) use reverse::{Reverse, reverse, watch_targets};
mod removal;
pub(super) use removal::abandon_orphan;
mod runtime;
mod schema;
#[cfg(test)]
mod service_tests;
mod store;
use dispatch::Host;

#[derive(Default, Deserialize, JsonSchema)]
pub(super) struct RootConfig {
    #[serde(default)]
    external_plugins: BTreeMap<String, External>,
}
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct External {
    executable: PathBuf,
    #[serde(default)]
    trust_paths: Vec<PathBuf>,
    #[serde(default = "timeout")]
    timeout_ms: u64,
}
fn timeout() -> u64 {
    15000
}
fn object() -> Value {
    json!({})
}
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum PullNewKeys {
    #[default]
    None,
    Discover,
}

fn looks_like_typed_envelope(v: &Value) -> bool {
    v.as_object().is_some_and(|map| {
        map.get("type").is_some_and(Value::is_string)
            && map.keys().all(|k| k == "type" || k == "value")
    })
}

fn to_typed_shorthand(v: &Value) -> Option<Value> {
    Some(match v {
        Value::Null => json!({"type": "null"}),
        Value::Bool(b) => json!({"type": "bool", "value": b}),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({"type": "int", "value": i})
            } else {
                json!({"type": "float", "value": n.as_f64()?})
            }
        }
        Value::String(s) => json!({"type": "string", "value": s}),
        Value::Array(items) => {
            let converted: Option<Vec<Value>> = items.iter().map(to_typed_shorthand).collect();
            json!({"type": "array", "value": converted?})
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                out.insert(k.clone(), to_typed_shorthand(val)?);
            }
            json!({"type": "object", "value": Value::Object(out)})
        }
    })
}

/// Normalize a manifest store value into wire `TypedValue` JSON.
/// Explicit `{ type, value }` envelopes are preserved verbatim; native TOML
/// scalars, arrays, and plain objects are promoted into matching `TypedValue`s.
pub(super) fn normalize_store_value(v: &Value) -> (Value, bool) {
    if v.is_object()
        && (serde_json::from_value::<situ_protocol::TypedValue>(v.clone()).is_ok()
            || looks_like_typed_envelope(v))
    {
        return (v.clone(), false);
    }
    match to_typed_shorthand(v) {
        Some(typed) => (typed, true),
        None => (v.clone(), false),
    }
}

/// Convert a wire `TypedValue` back into a native TOML/JSON shorthand value when unambiguous.
pub(super) fn from_typed_shorthand(v: &Value) -> Option<Value> {
    match v.get("type").and_then(Value::as_str)? {
        "bool" => Some(Value::Bool(v.get("value")?.as_bool()?)),
        "int" => Some(json!(v.get("value")?.as_i64()?)),
        "float" => Some(json!(v.get("value")?.as_f64()?)),
        "string" => Some(Value::String(v.get("value")?.as_str()?.to_owned())),
        "array" => {
            let arr = v.get("value")?.as_array()?;
            let items: Option<Vec<Value>> = arr.iter().map(from_typed_shorthand).collect();
            Some(Value::Array(items?))
        }
        "object" => {
            let obj = v.get("value")?.as_object()?;
            let mut out = serde_json::Map::new();
            for (k, val) in obj {
                out.insert(k.clone(), from_typed_shorthand(val)?);
            }
            let obj_val = Value::Object(out);
            if looks_like_typed_envelope(&obj_val) {
                return None;
            }
            Some(obj_val)
        }
        _ => None,
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Store {
    name: String,
    #[serde(default)]
    conflict_processes: Vec<String>,
    store: String,
    #[serde(default)]
    on_remove: Option<OnRemove>,
    #[serde(default = "object")]
    params: Value,
    #[serde(default)]
    values: BTreeMap<String, Value>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    pull_new_keys: PullNewKeys,
    #[serde(default)]
    constraints: BTreeMap<String, Constraint>,
    #[serde(default)]
    allowed_keys: Option<BTreeSet<String>>,
    #[serde(default)]
    when: Condition,
    #[serde(default)]
    stage: Option<String>,
    #[serde(default)]
    sensitive: bool,
}
impl Store {
    pub(super) fn validate_static(&self, root: &Root, p: &Path) -> R<()> {
        if !valid_id(&self.name)
            || (self.values.is_empty() && !matches!(self.pull_new_keys, PullNewKeys::Discover))
            || !matches!(self.stage.as_deref(), None | Some("files" | "stores"))
        {
            return Err(err("E_STORE_DECLARATION", p));
        }
        if let Some(d) = &self.direction
            && !matches!(d.as_str(), "one_way" | "two_way")
        {
            return Err(err("E_DIRECTION", p));
        }
        self.when.validate_static(root, p)
    }
}
#[derive(Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Constraint {
    #[serde(rename = "enum", default)]
    options: Option<Vec<Value>>,
    minimum: Option<f64>,
    maximum: Option<f64>,
}
impl Constraint {
    fn allows(&self, v: &Value) -> bool {
        let x = &v["value"];
        self.options
            .as_ref()
            .is_none_or(|values| values.contains(x))
            && self
                .minimum
                .is_none_or(|n| x.as_f64().is_some_and(|i| i >= n))
            && self
                .maximum
                .is_none_or(|n| x.as_f64().is_some_and(|i| i <= n))
    }
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Effect {
    name: String,
    #[serde(default)]
    conflict_processes: Vec<String>,
    effector: String,
    #[serde(default)]
    on_remove: Option<OnRemove>,
    #[serde(default = "object")]
    params: Value,
    #[serde(default)]
    watch: Vec<String>,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    action_version: Option<String>,
    #[serde(default)]
    trust_paths: Vec<PathBuf>,
    #[serde(default)]
    unknown_recovery: Option<Policy>,
    #[serde(default)]
    when: Condition,
}
impl Effect {
    pub(super) fn validate_static(&self, root: &Root, p: &Path) -> R<()> {
        if !valid_id(&self.name)
            || matches!(self.mode, Mode::OnInputChange) && self.watch.is_empty()
        {
            return Err(err("E_EFFECT_DECLARATION", p));
        }
        self.when.validate_static(root, p)
    }
}
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    Probe,
    OnInputChange,
}
#[derive(Default, Debug, Copy, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Policy {
    #[default]
    Block,
    DedupOpId,
    OverlapSafe,
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct LedgerState {
    #[serde(default)]
    stores: BTreeMap<String, store::State>,
    #[serde(default)]
    runtime: BTreeMap<String, runtime::State>,
    #[serde(default)]
    plugin_claims: BTreeMap<String, Vec<Claim>>,
    #[serde(default)]
    dispatch_sequence: u64,
    #[serde(default)]
    prune_meta: BTreeMap<String, removal::Meta>,
    #[serde(default)]
    cleanup_intents: BTreeMap<String, String>,
    #[serde(default)]
    cleanup_confirmed: BTreeMap<String, (String, bool)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retired_store_keys: BTreeMap<String, String>,
}
pub(super) fn cleanup_intent_digest(id: &str, op_id: &str) -> String {
    hash(&json!(["cleanup", id, op_id]))
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
enum Claim {
    File(PathBuf),
    Tree(PathBuf),
    Key(String),
    Service(String),
}
impl Claim {
    fn path(&self) -> Option<&Path> {
        match self {
            Self::File(p) | Self::Tree(p) => Some(p),
            _ => None,
        }
    }
    fn conflicts(&self, b: &Self) -> bool {
        match (self.path(), b.path()) {
            (Some(p), Some(q)) => {
                if p.starts_with(q) || q.starts_with(p) {
                    return true;
                }
                // Aliases on case-insensitive volumes need not have multiple links.
                fn physical(p: &Path) -> std::io::Result<Option<(u64, u128)>> {
                    match fs::symlink_metadata(p) {
                        Ok(m) if m.is_file() => Ok(Some(situ_pal::file_identity(p)?.0)),
                        Ok(_) => Ok(None),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                        Err(e) => Err(e),
                    }
                }
                match (physical(p), physical(q)) {
                    (Ok(a), Ok(b)) => a.is_some() && a == b,
                    _ => true,
                }
            }
            _ => self == b,
        }
    }
}
#[cfg(all(test, unix))]
#[test]
fn retained_plugin_and_file_claims_conflict_across_single_link_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("volume");
    fs::create_dir(&directory).unwrap();
    let path = directory.join("file");
    fs::write(&path, "content").unwrap();
    let mount = temp.path().join("alias");
    std::os::unix::fs::symlink(&directory, &mount).unwrap();
    let alias = mount.join("file");
    assert_eq!(situ_pal::file_identity(&alias).unwrap().1, 1);
    let l: Ledger =
        serde_json::from_value(json!({"schema_version":1,"writer_worktree":directory,"files":{}}))
            .unwrap();
    let mut other = l.clone();
    other
        .live
        .plugin_claims
        .insert("unit/effect/owner".into(), vec![Claim::File(alias)]);
    assert_eq!(
        check_file_claims(&path, &l, &BTreeMap::from([("other".into(), other)]))
            .unwrap_err()
            .0,
        "E_OWNER_CONFLICT"
    );
}

fn hash(v: &Value) -> String {
    digest(v.to_string().as_bytes())
}
fn next_id(l: &mut Ledger, id: &str) -> R<String> {
    l.live.dispatch_sequence = l
        .live
        .dispatch_sequence
        .checked_add(1)
        .ok_or_else(|| err("E_LEDGER", &l.writer_worktree))?;
    Ok(hash(&json!([
        l.writer_worktree,
        id,
        l.live.dispatch_sequence,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_string()
    ])))
}
#[derive(Clone, Serialize)]
struct Job {
    id: String,
    plugin: String,
    stage: String,
    action_digest: String,
    auth_digest: String,
    claims: Vec<Claim>,
    input_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_address_digest: Option<String>,
    #[serde(skip)]
    params: Value,
    #[serde(skip)]
    dir: PathBuf,
    #[serde(skip)]
    dependencies: Vec<PathBuf>,
    conflicts: Vec<String>,
    #[serde(rename = "declaration_digest", serialize_with = "serialize_digest")]
    declaration: Value,
    #[serde(skip)]
    task: Task,
    decision: &'static str,
    evidence: Value,
}
fn serialize_digest<S: serde::Serializer>(v: &Value, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&hash(v))
}
#[derive(Clone)]
enum Task {
    Store {
        key: String,
        desired: Value,
    },
    Effect {
        mode: Mode,
        policy: Policy,
        watch: Vec<String>,
        version: Option<String>,
    },
}
#[derive(Default, Serialize)]
pub(super) struct Plan {
    jobs: Vec<Job>,
    removals: Vec<removal::Remove>,
    issues: Vec<Value>,
    warnings: Vec<Value>,
    #[serde(skip)]
    results: Vec<Value>,
}
fn expand(v: Value, e: &Env, dir: &Path) -> R<Value> {
    Ok(match v {
        Value::String(s) => json!(e.expand(&s, dir, 0)?),
        Value::Array(a) => {
            Value::Array(a.into_iter().map(|v| expand(v, e, dir)).collect::<R<_>>()?)
        }
        Value::Object(m)
            if !m.is_empty()
                && m.keys()
                    .all(|k| matches!(k.as_str(), "linux" | "macos" | "unix" | "windows")) =>
        {
            expand(
                m.get(std::env::consts::OS)
                    .or_else(|| cfg!(unix).then(|| m.get("unix")).flatten())
                    .cloned()
                    .ok_or_else(|| err("E_PLATFORM", dir))?,
                e,
                dir,
            )?
        }
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| Ok((k, expand(v, e, dir)?)))
                .collect::<R<_>>()?,
        ),
        v => v,
    })
}
fn plugin_id(s: &str) -> bool {
    s.split('.').all(valid_id)
}
fn units(e: &Env, root: &Root, sel: &[String]) -> R<Vec<(String, PathBuf, Unit)>> {
    root.units
        .iter()
        .filter(|(n, _)| sel.is_empty() || sel.contains(n))
        .map(|(n, d)| {
            let dir = e.repo.join(d);
            let u: Unit = manifest(&e.repo, &dir.join("unit.toml"))?;
            Ok((n.clone(), dir, u))
        })
        .collect()
}
pub(super) fn health(e: &Env, r: &Root, l: &Ledger, selection: &[String]) -> R<Value> {
    let mut checks = vec![];
    let (jobs, _) = plan::jobs(e, r, Some(l), selection)?;
    for mut j in jobs {
        if e.only.as_ref().is_some_and(|id| id != &j.id) {
            continue;
        }
        let mut probe = || -> R<Value> {
            let h = Host::new(e, r, &j)?;
            j.action_digest = h.action.clone();
            j.auth_digest = h.auth.clone();
            h.health(&j)
        };
        match probe() {
            Ok(v) => {
                fn blocked(v: &Value) -> bool {
                    v["status"] == "blocked"
                        || v["level"] == "error"
                        || v.as_array()
                            .or_else(|| v["checks"].as_array())
                            .is_some_and(|a| a.iter().any(blocked))
                }
                let status = if blocked(&v) {
                    "blocked"
                } else {
                    v["status"].as_str().unwrap_or("checked")
                };
                checks.push(json!({"id":j.id,"status":status,"check":{"status":status}}));
            }
            Err(Diagnostic(code, file, _, _)) => {
                checks.push(json!({"id":j.id,"code":code,"file":file,"status":"blocked"}))
            }
        }
    }
    Ok(
        json!({"status":if checks.iter().any(|c|c["status"]=="blocked") {"blocked"} else {"complete"},"checks":checks}),
    )
}
pub(super) fn confirm(
    e: &Env,
    r: &Root,
    l: &mut Ledger,
    atom: &str,
    outcome: &str,
    expected: &str,
) -> R<()> {
    if expected.is_empty() {
        return Err(err("E_INTENT_CHANGED", &e.repo));
    }
    if let Some(op_id) = l.live.cleanup_intents.get(atom).cloned() {
        let digest = cleanup_intent_digest(atom, &op_id);
        if digest != expected || l.live.cleanup_confirmed.contains_key(atom) {
            return Err(err("E_INTENT_CHANGED", &e.repo));
        }
        let committed = match outcome {
            "committed" | "settled" => true,
            "not_committed" => false,
            _ => return Err(err("E_CONFIRM_OUTCOME", &e.repo)),
        };
        l.live
            .cleanup_confirmed
            .insert(atom.to_owned(), (expected.into(), committed));
        return save(e, &r.repo_id, l);
    }
    if let Some(s) = l.live.stores.get_mut(atom) {
        s.confirm(outcome, expected, &e.repo)?;
    } else if let Some(s) = l.live.runtime.get_mut(atom) {
        s.confirm(outcome, expected, &e.repo)?;
    } else {
        return Err(err("E_UNKNOWN_ATOM", &e.repo));
    }
    save(e, &r.repo_id, l)
}
impl Plan {
    pub(super) fn check_processes(&self) -> R<()> {
        for j in self.jobs.iter().filter(|j| {
            matches!(
                j.decision,
                "apply" | "retry" | "resend" | "overlap" | "deferred"
            ) && !j.conflicts.is_empty()
        }) {
            control::check_process_names(&j.conflicts.iter().cloned().collect(), &j.dir)?;
        }
        Ok(())
    }
    pub(super) fn sync_blocked(&self, up: &Value) -> bool {
        let pulls = up["atoms"].as_array();
        !self.issues.is_empty()
            || self.jobs.iter().any(|j| {
                j.decision.starts_with("E_")
                    && !(matches!(j.decision, "E_LOCAL_DRIFT" | "E_CONFLICT" | "E_UNBASELINED")
                        && pulls.is_some_and(|items| {
                            items
                                .iter()
                                .any(|a| a["id"] == j.id && a["action"] == "pull")
                        }))
            })
    }
    pub(super) fn retain_only(&mut self, only: &str) -> usize {
        self.jobs.retain(|j| j.id == only);
        self.removals.retain(|j| j.id == only);
        self.issues
            .retain(|v| v.get("id").is_none_or(|id| id == only));
        self.warnings
            .retain(|v| v.get("id").is_none_or(|id| id == only));
        self.jobs.len() + self.removals.len()
    }
    pub(super) fn blocked(&self) -> bool {
        !self.issues.is_empty() || self.jobs.iter().any(|j| j.decision.starts_with("E_"))
    }
    pub(super) fn pending(&self) -> bool {
        !self.removals.is_empty()
            || self
                .jobs
                .iter()
                .any(|j| !matches!(j.decision, "ok" | "record" | "acknowledge" | "skipped"))
    }
    pub(super) fn reserve(&self, l: &mut Ledger) {
        for j in &self.jobs {
            if l.live
                .stores
                .get(&j.id)
                .is_some_and(store::State::unresolved)
            {
                continue;
            }
            l.live.plugin_claims.insert(j.id.clone(), j.claims.clone());
            if j.declaration["on_remove"] == "prune" {
                l.live
                    .prune_meta
                    .insert(j.id.clone(), removal::Meta::capture(j));
            } else {
                l.live.prune_meta.remove(&j.id);
            }
        }
    }
    pub(super) fn results(&self) -> Value {
        json!({"items":self.results,"warnings":self.warnings})
    }
    pub(super) fn commit_removals(
        &mut self,
        stages: &[&str],
        e: &Env,
        r: &Root,
        l: &mut Ledger,
        completed: &mut Vec<PathBuf>,
    ) -> R<()> {
        for stage in stages {
            for item in self.removals.iter().filter(|i| i.stage == *stage) {
                item.commit(e, r, l)?;
                self.results.push(json!({"id":item.id,"status":"removed"}));
                completed.push(PathBuf::from(&item.id));
            }
        }
        Ok(())
    }
    pub(super) fn commit_jobs(
        &mut self,
        e: &Env,
        r: &Root,
        l: &mut Ledger,
        completed: &mut Vec<PathBuf>,
        groups: &shared::Groups,
    ) -> R<()> {
        for stage in ["files", "stores", "activate"] {
            let stage_jobs: Vec<&Job> = self.jobs.iter().filter(|j| j.stage == stage).collect();
            let mut idx = 0;
            while idx < stage_jobs.len() {
                let j = stage_jobs[idx];
                // Group contiguous store apply/retry jobs belonging to the same store
                // declaration into one batch round trip when the store declares `batch = true`.
                if matches!(j.task, Task::Store { .. }) && matches!(j.decision, "apply" | "retry") {
                    let group_owner = plan::owner(&j.id);
                    let mut end = idx + 1;
                    while end < stage_jobs.len() {
                        let next = stage_jobs[end];
                        if matches!(next.task, Task::Store { .. })
                            && next.plugin == j.plugin
                            && plan::owner(&next.id) == group_owner
                            && next.params == j.params
                            && matches!(next.decision, "apply" | "retry")
                        {
                            end += 1;
                        } else {
                            break;
                        }
                    }
                    if end - idx > 1 {
                        let batch = &stage_jobs[idx..end];
                        let h = Host::new(e, r, j)?;
                        let first_desc = h.call(j, "describe", json!({}))?;
                        if first_desc["capabilities"]["batch"] == true {
                            let conflicts: BTreeSet<String> = batch
                                .iter()
                                .flat_map(|job| job.conflicts.iter().cloned())
                                .collect();
                            if !conflicts.is_empty() {
                                control::check_process_names(&conflicts, &j.dir)?;
                            }
                            for (offset, job) in batch.iter().enumerate() {
                                h.check(job)?;
                                let current = if offset == 0 {
                                    first_desc.clone()
                                } else {
                                    h.call(job, "describe", json!({}))?
                                };
                                if job.claims != plan::resolve_claims(job, e, &current)? {
                                    return Err(err("E_PLAN_CHANGED", &job.dir));
                                }
                            }
                            let outcomes = store::commit_batch(batch, &h, l)?;
                            for w in h.warnings.take() {
                                if !self.warnings.contains(&w) {
                                    self.warnings.push(w);
                                }
                            }
                            let mut first_err: Option<Diagnostic> = None;
                            for (job, res) in batch.iter().zip(outcomes) {
                                match res {
                                    Ok(()) => {
                                        let status = if l
                                            .live
                                            .stores
                                            .get(&job.id)
                                            .is_some_and(|s| s.pending_activation)
                                        {
                                            "pending_activation"
                                        } else {
                                            "applied"
                                        };
                                        self.results.push(json!({"id": job.id, "status": status}));
                                        completed.push(PathBuf::from(&job.id));
                                    }
                                    Err(diag) => {
                                        self.results.push(json!({
                                            "id": job.id,
                                            "status": "failed",
                                            "code": diag.0
                                        }));
                                        if first_err.is_none() {
                                            first_err = Some(diag);
                                        }
                                    }
                                }
                            }
                            if let Some(err_diag) = first_err {
                                return Err(err_diag);
                            }
                            idx = end;
                            continue;
                        }
                    }
                }
                if matches!(
                    j.decision,
                    "apply" | "retry" | "resend" | "overlap" | "deferred"
                ) && !j.conflicts.is_empty()
                {
                    control::check_process_names(&j.conflicts.iter().cloned().collect(), &j.dir)?;
                }
                let h = Host::new(e, r, j)?;
                h.check(j)?;
                let current = h.call(j, "describe", json!({}))?;
                if j.claims != plan::resolve_claims(j, e, &current)? {
                    return Err(err("E_PLAN_CHANGED", &j.dir));
                }
                let result = match &j.task {
                    Task::Store { .. } => store::commit(j, &h, l),
                    Task::Effect { .. } => runtime::commit(j, &h, l, groups),
                };
                for w in h.warnings.take() {
                    if !self.warnings.contains(&w) {
                        self.warnings.push(w);
                    }
                }
                if let Err(Diagnostic(code, _, _, _)) = &result {
                    self.results
                        .push(json!({"id":j.id,"status":"failed","code":code}));
                }
                result?;
                if !matches!(j.decision, "ok" | "skipped") {
                    let status = if l
                        .live
                        .stores
                        .get(&j.id)
                        .is_some_and(|s| s.pending_activation)
                    {
                        "pending_activation"
                    } else if matches!(
                        l.live.runtime.get(&j.id),
                        Some(runtime::State::Acknowledged { .. })
                    ) {
                        "acknowledged"
                    } else {
                        "applied"
                    };
                    self.results.push(json!({"id":j.id,"status":status}));
                    completed.push(PathBuf::from(&j.id));
                }
                idx += 1;
            }
        }
        Ok(())
    }
}
