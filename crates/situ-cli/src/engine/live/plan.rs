use super::*;
impl Plan {
    pub(in super::super) fn changed(&self) -> bool {
        !self.jobs.is_empty() || !self.removals.is_empty()
    }
}
pub(super) fn jobs(
    e: &Env,
    r: &Root,
    l: Option<&Ledger>,
    selection: &[String],
) -> R<(Vec<Job>, BTreeSet<String>)> {
    let mut out = vec![];
    let mut active = BTreeSet::new();
    for (unit, dir, u) in units(e, r, selection)? {
        if !valid_id(&unit) || u.unit.name != unit {
            return Err(err("E_UNIT_NAME", &dir));
        }
        if let Some(l) = l
            && !u.unit.when.enabled(r, l, &dir)?
        {
            continue;
        }
        active.insert(unit.clone());
        let mut names = BTreeSet::new();
        let mut make = |id: String,
                        plugin: String,
                        params: Value,
                        stage: String,
                        dependencies: Vec<PathBuf>,
                        extra_conflicts: &[String],
                        declaration: Value,
                        task: Task|
         -> R<()> {
            if !plugin_id(&plugin) || !names.insert(id.clone()) {
                return Err(err("E_PLUGIN_ID", &dir));
            }
            let params = expand(params, e, &dir)?;
            if !params.is_object() {
                return Err(err("E_PLUGIN_PARAMS", &dir));
            }
            out.push(Job {
                id,
                plugin,
                stage,
                params,
                dir: dir.clone(),
                task,
                claims: vec![],
                input_hash: String::new(),
                requested_address_digest: None,
                action_digest: String::new(),
                auth_digest: String::new(),
                decision: "unplanned",
                evidence: Value::Null,
                dependencies,
                conflicts: u
                    .unit
                    .conflict_processes
                    .iter()
                    .chain(extra_conflicts)
                    .cloned()
                    .collect(),
                declaration,
            });
            Ok(())
        };
        for (index, s) in u.stores.into_iter().enumerate() {
            if let Some(l) = l
                && !s.when.enabled(r, l, &dir)?
            {
                continue;
            }
            if !valid_id(&s.name)
                || (s.values.is_empty() && !matches!(s.pull_new_keys, PullNewKeys::Discover))
                || !matches!(s.stage.as_deref(), None | Some("files" | "stores"))
            {
                return Err(err("E_STORE_DECLARATION", &dir));
            }
            for (k, v) in s.values {
                let direction = s
                    .direction
                    .as_deref()
                    .or(r.defaults.direction.as_deref())
                    .unwrap_or("one_way");
                let constraint = s.constraints.get(&k).cloned().unwrap_or_default();
                let expanded = expand(v.clone(), e, &dir)?;
                let (desired, _shorthand) = normalize_store_value(&expanded);
                if !matches!(direction, "one_way" | "two_way")
                    || s.allowed_keys
                        .as_ref()
                        .is_some_and(|keys| !keys.contains(&k))
                    || !constraint.allows(&desired)
                {
                    return Err(err("E_STORE_CONSTRAINT", &dir));
                }
                if (k.is_empty() && s.store != "win-reg") || k.contains('\0') {
                    return Err(err("E_STORE_KEY", &dir));
                }
                make(
                    format!("{unit}/store/{}/{}", s.name, digest(k.as_bytes())),
                    s.store.clone(),
                    s.params.clone(),
                    s.stage.clone().unwrap_or_default(),
                    vec![],
                    &s.conflict_processes,
                    json!({
                        "direction": direction,
                        "on_remove": s.on_remove.unwrap_or(r.defaults.on_remove),
                        "constraint": constraint,
                        "index": index,
                        "sensitive": s.sensitive,
                        "reversible": v == expanded && !v.to_string().contains("${")
                    }),
                    Task::Store { key: k, desired },
                )?;
            }
        }
        for f in u.effects {
            if let Some(l) = l
                && !f.when.enabled(r, l, &dir)?
            {
                continue;
            }
            if !valid_id(&f.name) || matches!(f.mode, Mode::OnInputChange) && f.watch.is_empty() {
                return Err(err("E_EFFECT_DECLARATION", &dir));
            }
            let decl = json!({"mode":f.mode,"on_remove":f.on_remove.unwrap_or(r.defaults.on_remove),"unknown_recovery":f.unknown_recovery,"params":if f.effector=="exec"{&f.params}else{&Value::Null}});
            make(
                format!("{unit}/effect/{}", f.name),
                f.effector,
                f.params,
                "activate".into(),
                f.trust_paths,
                &f.conflict_processes,
                decl,
                Task::Effect {
                    mode: f.mode,
                    policy: f.unknown_recovery.unwrap_or_default(),
                    watch: f.watch,
                    version: f.action_version,
                },
            )?;
        }
    }
    Ok((out, active))
}

pub(super) struct DiscoverStore {
    pub unit: String,
    pub dir: PathBuf,
    pub index: usize,
    pub name: String,
    pub plugin: String,
    pub params: Value,
    pub declared_keys: BTreeSet<String>,
    pub allowed_keys: Option<BTreeSet<String>>,
    pub constraints: BTreeMap<String, Constraint>,
    pub sensitive: bool,
    pub prefer_shorthand: bool,
    pub pull_new_keys: PullNewKeys,
}

pub(super) fn two_way_stores(
    e: &Env,
    r: &Root,
    l: &Ledger,
    selection: &[String],
) -> R<Vec<DiscoverStore>> {
    let mut out = Vec::new();
    for (unit, dir, u) in units(e, r, selection)? {
        if !valid_id(&unit) || u.unit.name != unit {
            return Err(err("E_UNIT_NAME", &dir));
        }
        if !u.unit.when.enabled(r, l, &dir)? {
            continue;
        }
        for (index, s) in u.stores.into_iter().enumerate() {
            if !s.when.enabled(r, l, &dir)? {
                continue;
            }
            let direction = s
                .direction
                .as_deref()
                .or(r.defaults.direction.as_deref())
                .unwrap_or("one_way");
            if direction != "two_way" {
                continue;
            }
            if !valid_id(&s.name)
                || (s.values.is_empty() && !matches!(s.pull_new_keys, PullNewKeys::Discover))
                || !plugin_id(&s.store)
            {
                return Err(err("E_STORE_DECLARATION", &dir));
            }
            let params = expand(s.params, e, &dir)?;
            if !params.is_object() {
                return Err(err("E_PLUGIN_PARAMS", &dir));
            }
            let prefer_shorthand =
                s.values.is_empty() || s.values.values().all(|v| normalize_store_value(v).1);
            out.push(DiscoverStore {
                unit: unit.clone(),
                dir: dir.clone(),
                index,
                name: s.name,
                plugin: s.store,
                params,
                declared_keys: s.values.keys().cloned().collect(),
                allowed_keys: s.allowed_keys,
                constraints: s.constraints,
                sensitive: s.sensitive,
                prefer_shorthand,
                pull_new_keys: s.pull_new_keys,
            });
        }
    }
    Ok(out)
}
fn location<'a>(d: &'a Value, p: &'a Value) -> Option<&'a str> {
    d.get("target")
        .or_else(|| {
            d.get("param")
                .and_then(Value::as_str)
                .and_then(|k| p.get(k))
        })?
        .as_str()
}
pub(super) fn resolve_claims(j: &Job, e: &Env, desc: &Value) -> R<Vec<Claim>> {
    let defs = desc["claims"]
        .as_array()
        .ok_or_else(|| err("E_PLUGIN_CLAIMS", &j.dir))?;
    let mut out = vec![];
    for d in defs {
        let s = location(d, &j.params)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err("E_PLUGIN_CLAIMS", &j.dir))?;
        let claim = match d["kind"].as_str() {
            Some(kind @ ("file" | "tree")) => {
                let path = situ_lua::plugin_path(s);
                let raw = path.as_ref();
                if !raw.is_absolute() {
                    return Err(err("E_PLUGIN_CLAIMS", raw));
                }
                let mut p = disk(situ_pal::entry(raw), raw)?;
                if let Some(m) = metadata(&p)? {
                    let linked = situ_pal::is_link_metadata(&m);
                    if linked && e.isolated {
                        return Err(err("E_ISOLATED_WRITE_ESCAPE", &p));
                    }
                    if linked {
                        p = disk(p.canonicalize(), &p)?;
                    }
                    let m = disk(fs::metadata(&p), &p)?;
                    if kind == "tree" && !m.is_dir() || kind == "file" && !m.is_file() {
                        return Err(err("E_TARGET_TYPE", &p));
                    }
                    if kind == "file" && disk(situ_pal::file_identity(&p), &p)?.1 > 1 {
                        return Err(err("E_TARGET_HARDLINK", &p));
                    }
                }
                if e.isolated && (!p.starts_with(&e.home) || p == e.home) {
                    return Err(err("E_ISOLATED_WRITE_ESCAPE", &p));
                }
                if [&e.repo, &e.state]
                    .iter()
                    .any(|x| p.starts_with(x) || x.starts_with(&p))
                {
                    return Err(err("E_OWNER_CONFLICT", &p));
                }
                if kind == "file" {
                    Claim::File(p)
                } else {
                    Claim::Tree(p)
                }
            }
            Some("key" | "native_key") => {
                let mut address = s.to_string();
                if let Task::Store { key, .. } = &j.task {
                    address = json!([s, key]).to_string();
                }
                if j.plugin == "win-reg" {
                    address = address.to_lowercase();
                }
                Claim::Key(address)
            }
            Some("service") => Claim::Service(s.into()),
            _ => return Err(err("E_PLUGIN_CLAIMS", &j.dir)),
        };
        out.push(claim);
    }
    if out.is_empty() {
        return Err(err("E_PLUGIN_CLAIMS", &j.dir));
    }
    Ok(out)
}
pub(super) fn owner(id: &str) -> &str {
    if id.split('/').nth(1) == Some("store") {
        id.rsplit_once('/').map_or(id, |(s, _)| s)
    } else {
        id
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Shared ownership paths and selected input projections are separate preflight inputs"
)]
pub(in super::super) fn preflight(
    e: &Env,
    r: &Root,
    l: &Ledger,
    others: &BTreeMap<String, Ledger>,
    selection: &[String],
    rows: &[Row],
    shared_paths: &[PathBuf],
    projected: &BTreeMap<PathBuf, String>,
) -> R<Plan> {
    let (jobs, active) = jobs(e, r, Some(l), selection)?;
    let mut p = Plan::default();
    let files = rows
        .iter()
        .map(|r| r.target.clone())
        .chain(shared_paths.iter().cloned())
        .chain(
            std::iter::once(l)
                .chain(others.values())
                .flat_map(|l| l.files.keys().chain(l.shared.keys()).cloned()),
        )
        .map(Claim::File)
        .collect::<Vec<_>>();
    // Dependent probes within a unit retain declaration order. Independent
    // units inspect concurrently, then publish their findings in stable order.
    use rayon::prelude::*;
    let mut units: BTreeMap<String, Vec<Job>> = BTreeMap::new();
    for j in jobs {
        units
            .entry(j.id.split('/').next().unwrap_or("").into())
            .or_default()
            .push(j);
    }
    let batches: Vec<_> = units
        .into_values()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|jobs| {
            let mut p = Plan::default();
            // Prefetch keys in one batch read per store declaration when `capabilities.batch` is true.
            let mut prefetched: BTreeMap<String, store::Read> = BTreeMap::new();
            let mut store_groups: BTreeMap<(&str, String), Vec<&Job>> = BTreeMap::new();
            for j in &jobs {
                if e.only.as_ref().is_some_and(|id| id != &j.id) {
                    continue;
                }
                if matches!(j.task, Task::Store { .. })
                    && l.live.stores.get(&j.id).is_none_or(|s| !s.unresolved())
                    && !l.live.cleanup_intents.contains_key(&j.id)
                {
                    store_groups
                        .entry((owner(&j.id), j.params.to_string()))
                        .or_default()
                        .push(j);
                }
            }
            for group in store_groups.into_values() {
                if group.len() > 1
                    && let Ok(h) = Host::new(e, r, group[0])
                    && let Ok(desc) = h.call(group[0], "describe", json!({}))
                    && desc["capabilities"]["batch"] == true
                    && desc["kind"].as_str().is_none_or(|k| k == "store")
                    && schema::validate(&desc["params_schema"], &group[0].params, &group[0].dir)
                        .is_ok()
                    && let Ok(batch) = store::read_many(&group, &h, l)
                {
                    prefetched.extend(batch);
                }
            }
            for mut j in jobs {
                if e.only.as_ref().is_some_and(|id| id != &j.id) {
                    continue;
                }
                let unresolved = l.live.stores.get(&j.id).filter(|s| s.unresolved());
                let mut check = || -> R<()> {
                    if let Some(s) = unresolved {
                        j.evidence = json!({"intent_digest":s.intent_digest()});
                        let claims = l
                            .live
                            .plugin_claims
                            .get(&j.id)
                            .ok_or_else(|| err("E_STORE_OUTCOME_UNKNOWN", &j.dir))?;
                        store::bind(&mut j, s, claims, e)?;
                    }
                    let h = Host::new(e, r, &j)?;
                    if let Some(op_id) = l.live.cleanup_intents.get(&j.id) {
                        j.evidence = json!({"intent_digest": cleanup_intent_digest(&j.id, op_id)});
                        return Err(err("E_CLEANUP_OUTCOME_UNKNOWN", &j.dir));
                    }
                    j.action_digest = h.action.clone();
                    j.auth_digest = h.auth.clone();
                    if let Some(s) = unresolved {
                        store::check_binding(&j, s)?;
                    }
                    let desc = h.call(&j, "describe", json!({}))?;
                    let caps = &desc["capabilities"];
                    if let Some(schema) = desc.get("params_schema") {
                        schema::validate(schema, &j.params, &j.dir)?;
                    }
                    j.input_hash = hash(&json!([j.params, j.plugin]));
                    j.claims = resolve_claims(&j, e, &desc)?;
                    if j.claims.iter().enumerate().any(|(i, c)| {
                        j.claims[..i].iter().any(|b| {
                            matches!((c, b), (Claim::File(_), Claim::File(_)))
                                && c != b
                                && c.conflicts(b)
                        })
                    }) || j.claims.iter().any(|c| {
                        files.iter().any(|f| c.conflicts(f))
                            || others.values().any(|l| {
                                l.live
                                    .plugin_claims
                                    .values()
                                    .flatten()
                                    .any(|b| c.conflicts(b))
                            })
                            || l.live.plugin_claims.iter().any(|(k, cs)| {
                                cs.iter()
                                    .any(|b| (owner(k) != owner(&j.id) || c != b) && c.conflicts(b))
                            })
                            || p.jobs.iter().any(|b| {
                                b.claims.iter().any(|x| {
                                    (owner(&b.id) != owner(&j.id) || c != x) && c.conflicts(x)
                                })
                            })
                    }) {
                        return Err(err("E_OWNER_CONFLICT", &j.dir));
                    }
                    if let Some(old) = l.live.plugin_claims.get(&j.id)
                        && old != &j.claims
                    {
                        return Err(err("E_CLAIM_CHANGED", &j.dir));
                    }
                    match &mut j.task {
                        Task::Store { .. } => {
                            let stage = caps["stage"].as_str().unwrap_or("stores");
                            if !matches!(stage, "stores" | "files")
                                || !j.stage.is_empty() && stage != j.stage
                                || caps["read"] != true
                                || caps["apply"] != true
                            {
                                return Err(err("E_STORE_CAPABILITIES", &j.dir));
                            }
                            j.stage = stage.into();
                            match caps["concurrency"].as_str() {
                                Some("atomic") => {}
                                Some("best_effort")
                                    if j.claims.iter().all(|c| matches!(c, Claim::Key(_)))
                                        || e.isolated
                                            && matches!(
                                                j.plugin.as_str(),
                                                "win-reg" | "macos-defaults" | "dconf"
                                            ) => {}
                                _ => return Err(err("E_STORE_CONCURRENCY", &j.dir)),
                            };
                            let pre = prefetched.remove(&j.id);
                            store::inspect_with_read(&mut j, &h, l, pre)?;
                        }
                        Task::Effect {
                            policy, version, ..
                        } => {
                            if version.is_none()
                                && let Some(v) = desc.get("action_version")
                            {
                                *version = Some(
                                    v.as_str()
                                        .ok_or_else(|| err("E_PLUGIN_PROTOCOL", &j.dir))?
                                        .to_owned(),
                                );
                            }
                            if let Some(v) = desc.get("unknown_recovery") {
                                let declared: Policy = serde_json::from_value(v.clone())
                                    .map_err(|_| err("E_PLUGIN_PROTOCOL", &j.dir))?;
                                if !j.declaration["unknown_recovery"].is_null()
                                    && json!(policy) != *v
                                    && j.plugin != "exec"
                                {
                                    return Err(err("E_RECOVERY_POLICY", &j.dir));
                                }
                                if j.declaration["unknown_recovery"].is_null() {
                                    *policy = declared;
                                }
                            } else if !matches!(policy, Policy::Block) && j.plugin != "exec" {
                                return Err(err("E_RECOVERY_POLICY", &j.dir));
                            }
                            if j.plugin == "exec" && matches!(policy, Policy::DedupOpId) {
                                return Err(err("E_RECOVERY_POLICY", &j.dir));
                            }
                            runtime::inspect(&mut j, &h, l, rows, projected, &mut p.warnings)?;
                            if j.decision == "deferred" {
                                let after = j.evidence["after"]
                                    .as_str()
                                    .ok_or_else(|| err("E_DEFERRED_PRECONDITION", &j.dir))?;
                                let unit = j.id.split('/').next().unwrap_or("");
                                let names = [
                                    format!("{unit}/store/{after}"),
                                    format!("{unit}/effect/{after}"),
                                ];
                                let mut candidates = p
                                    .jobs
                                    .iter()
                                    .filter(|prior| names.iter().any(|s| s == owner(&prior.id)));
                                let first = candidates.next();
                                let after_path = situ_lua::plugin_path(after);
                                let file_prerequisite = after_path.is_absolute()
                                    && rows.iter().any(|row| {
                                        row.target == *after_path
                                            && row.unit == unit
                                            && row.kind == Kind::File
                                            && row.action == "publish"
                                            && row.local.is_none()
                                    });
                                if !file_prerequisite
                                    && (!valid_id(after)
                                        || first.is_none_or(|first| {
                                            let same_owner = candidates
                                                .clone()
                                                .all(|p| owner(&p.id) == owner(&first.id));
                                            !same_owner
                                                || !std::iter::once(first).chain(candidates).any(
                                                    |prior| {
                                                        matches!(
                                                            prior.decision,
                                                            "apply"
                                                                | "retry"
                                                                | "resend"
                                                                | "overlap"
                                                        )
                                                    },
                                                )
                                        }))
                                {
                                    return Err(err("E_DEFERRED_PRECONDITION", &j.dir));
                                }
                            }
                        }
                    }
                    p.warnings.extend(h.warnings.take());
                    Ok(())
                };
                if let Err(Diagnostic(code, file, _, _)) = check() {
                    let code = if unresolved.is_some() {
                        "E_STORE_OUTCOME_UNKNOWN"
                    } else {
                        code
                    };
                    j.decision = code;
                    let mut issue = json!({"code":code,"file":file,"id":j.id});
                    if let Some(d) = j.evidence.get("intent_digest").filter(|v| v.is_string()) {
                        issue["intent_digest"] = d.clone();
                    }
                    p.issues.push(issue);
                }
                p.jobs.push(j);
            }
            p
        })
        .collect();
    for mut batch in batches {
        for j in &mut batch.jobs {
            if j.claims.iter().any(|c| {
                p.jobs
                    .iter()
                    .any(|prior| prior.claims.iter().any(|other| other.conflicts(c)))
            }) {
                j.decision = "E_OWNER_CONFLICT";
                p.issues
                    .push(json!({"code":j.decision,"file":j.dir,"id":j.id}));
            }
        }
        p.jobs.append(&mut batch.jobs);
        p.issues.append(&mut batch.issues);
        p.warnings.append(&mut batch.warnings);
    }
    for (id, claims) in &l.live.plugin_claims {
        if !p.jobs.iter().any(|j| &j.id == id) {
            if claims.iter().any(|c| files.iter().any(|f| c.conflicts(f))) {
                p.issues.push(json!({"code":"E_OWNER_CONFLICT","id":id}));
            }
            if e.only.as_ref().is_none_or(|s| s == id)
                && !e.temporary
                && id.split('/').next().is_some_and(|unit| {
                    active.contains(unit) || selection.is_empty() && !r.units.contains_key(unit)
                })
            {
                match removal::prepare(id, claims, e, r, l) {
                    Ok(remove) => p.removals.push(remove),
                    Err(Diagnostic(code, file, _, _)) => {
                        let mut issue = json!({
                            "code": code,
                            "file": file,
                            "id": id,
                            "receipt_digest": removal::digest_receipt(id, l)
                        });
                        if let Some(op_id) = l.live.cleanup_intents.get(id) {
                            issue["intent_digest"] = json!(cleanup_intent_digest(id, op_id));
                        }
                        p.issues.push(issue);
                    }
                };
            }
        }
    }
    for other in others.values() {
        if other.live.plugin_claims.values().flatten().any(|c| {
            files
                .iter()
                .take(rows.len() + shared_paths.len())
                .any(|f| c.conflicts(f))
        }) {
            p.issues.push(json!({"code":"E_OWNER_CONFLICT"}));
        }
    }
    Ok(p)
}
pub(in super::super) fn trust(e: &Env, r: &Root, path: bool) -> R<()> {
    let mut all = jobs(e, r, None, &[])?.0;
    for (unit, dir, u) in units(e, r, &[])? {
        if !valid_id(&unit) || u.unit.name != unit {
            return Err(err("E_UNIT_NAME", &dir));
        }
        for s in u.stores {
            if s.values.is_empty() && matches!(s.pull_new_keys, PullNewKeys::Discover) {
                if !valid_id(&s.name) || !plugin_id(&s.store) {
                    return Err(err("E_STORE_DECLARATION", &dir));
                }
                let params = expand(s.params, e, &dir)?;
                all.push(Job {
                    id: format!("{unit}/store/{}", s.name),
                    plugin: s.store,
                    stage: "stores".into(),
                    params,
                    dir: dir.clone(),
                    task: Task::Store {
                        key: String::new(),
                        desired: Value::Null,
                    },
                    claims: vec![],
                    input_hash: String::new(),
                    requested_address_digest: None,
                    action_digest: String::new(),
                    auth_digest: String::new(),
                    decision: "unplanned",
                    evidence: Value::Null,
                    dependencies: vec![],
                    conflicts: vec![],
                    declaration: Value::Null,
                });
            }
        }
    }
    dispatch::grant(e, r, &all, path)
}
