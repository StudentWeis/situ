//! Public report boundary. Never probe a target or invoke a plugin to explain a result.
use super::*;
use toml_edit::{Document, Item};

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}
fn field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}
fn pick(v: &Value, fields: &[&str]) -> Value {
    Value::Object(
        fields
            .iter()
            .filter_map(|&key| Some((key.into(), v.get(key)?.clone())))
            .collect(),
    )
}

struct ReadStamp {
    hash: blake3::Hash,
    invalid: Option<Value>,
    changed: bool,
}
// File planning can read manifests on Rayon workers. Keep no manifest payload here.
static READS: std::sync::Mutex<BTreeMap<PathBuf, ReadStamp>> =
    std::sync::Mutex::new(BTreeMap::new());
pub(crate) fn clear_reads() {
    READS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}
pub(crate) fn parse_manifest<T: serde::de::DeserializeOwned>(
    path: &Path,
    content: &str,
) -> Result<T, toml::de::Error> {
    let result = toml::from_str(content);
    let hash = blake3::hash(content.as_bytes());
    let invalid = result
        .as_ref()
        .err()
        .and_then(|e: &toml::de::Error| e.span())
        .and_then(|s| position(path, content, s.start));
    let mut reads = READS.lock().unwrap_or_else(|e| e.into_inner());
    let stamp = reads.entry(path.into()).or_insert(ReadStamp {
        hash,
        invalid: None,
        changed: false,
    });
    stamp.changed |= stamp.hash != hash;
    if invalid.is_some() {
        stamp.invalid = invalid;
    }
    result
}
fn position(path: &Path, src: &str, byte: usize) -> Option<Value> {
    let prefix = src.get(..byte)?;
    Some(
        json!({"file":path,"line":1 + prefix.bytes().filter(|b| *b == b'\n').count(),"column":1 + prefix.rsplit('\n').next()?.chars().count()}),
    )
}
// Exact producer indices take precedence; legacy whole-file reverse results have only a target.
fn resource<'a>(doc: &'a Item, v: &Value, home: Option<&Path>) -> Option<&'a Item> {
    let rs = doc.get("resources")?;
    if let Some(index) = v["resource"].as_u64().or_else(|| v["pull"].as_u64()) {
        return rs.get(usize::try_from(index).ok()?);
    }
    if v["withdrawn"] == true || v.get("resource").is_some_and(Value::is_null) {
        return None;
    }
    let target = Path::new(field(v, "target")?);
    let mut matches = (0..).map_while(|i| rs.get(i)).filter(|r| {
        r.get("target").and_then(Item::as_str).is_some_and(|t| {
            if let Some(rel) = t.strip_prefix("${home}/").or_else(|| t.strip_prefix("~/")) {
                home.is_some_and(|h| h.join(rel) == target)
            } else {
                Path::new(t) == target
            }
        })
    });
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}
struct Sources {
    repo: PathBuf,
    root: PathBuf,
    units: BTreeMap<String, PathBuf>,
    docs: BTreeMap<PathBuf, Option<Document<String>>>,
    reads: BTreeMap<PathBuf, ReadStamp>,
    home: Option<PathBuf>,
}
impl Sources {
    fn new(cli: &Cli) -> Option<Self> {
        let reads = std::mem::take(&mut *READS.lock().unwrap_or_else(|e| e.into_inner()));
        if reads.is_empty() {
            return None;
        }
        let repo = cli.repo.canonicalize().ok()?;
        let root = repo.join("situ.toml");
        let mut this = Self {
            home: cli.home.clone().or_else(|| {
                std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                    .map(PathBuf::from)
            }),
            repo,
            root: root.clone(),
            units: BTreeMap::new(),
            docs: BTreeMap::new(),
            reads,
        };
        if let Some(doc) = this.source(&root) {
            let units = doc
                .get("units")
                .and_then(Item::as_table_like)
                .map(|t| {
                    t.iter()
                        .filter_map(|(name, v)| Some((name.to_owned(), PathBuf::from(v.as_str()?))))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            this.units.extend(
                units
                    .into_iter()
                    .map(|(n, p)| (n, this.repo.join(p).join("unit.toml"))),
            );
        }
        Some(this)
    }
    fn source(&mut self, path: &Path) -> Option<&Document<String>> {
        let is_root = path == self.root;
        if !is_root && !self.units.values().any(|p| p == path) {
            return None;
        }
        self.docs
            .entry(path.into())
            .or_insert_with(|| {
                let stamp = self.reads.get(path)?;
                if stamp.changed || stamp.invalid.is_some() {
                    return None;
                }
                let real = path.canonicalize().ok()?;
                if !real.starts_with(&self.repo) || !real.is_file() {
                    return None;
                }
                let src = fs::read_to_string(&real).ok()?;
                if blake3::hash(src.as_bytes()) != stamp.hash {
                    return None;
                }
                Document::parse(src).ok()
            })
            .as_ref()
    }
    fn sensitive(&mut self, v: &Value) -> Option<bool> {
        let id = field(v, "id").unwrap_or("");
        let unit = field(v, "unit").or_else(|| id.split_once('/').map(|x| x.0))?;
        let path = self.units.get(unit)?.clone();
        let home = self.home.clone();
        let doc = self.source(&path)?;
        if let Some(r) = resource(doc.as_item(), v, home.as_deref()) {
            return Some(
                ["private", "sensitive"]
                    .iter()
                    .any(|k| r.get(*k).and_then(Item::as_bool) == Some(true)),
            );
        }
        let mut parts = id.split('/');
        if parts.next().is_some()
            && parts.next() == Some("store")
            && let Some(name) = parts.next()
            && let Some(stores) = doc.as_item().get("stores")
        {
            let mut matched = (0..)
                .map_while(|i| stores.get(i))
                .filter(|r| r.get("name").and_then(Item::as_str) == Some(name));
            let decl = matched.next()?;
            if matched.next().is_some() {
                return None;
            }
            return Some(decl.get("sensitive").and_then(Item::as_bool) == Some(true));
        }
        None
    }
    fn store_can_pull(&mut self, id: &str) -> Option<bool> {
        let mut parts = id.split('/');
        let path = self.units.get(parts.next()?)?.clone();
        if parts.next()? != "store" {
            return None;
        }
        let name = parts.next()?;
        let root = self.root.clone();
        let default = self
            .source(&root)?
            .get("defaults")
            .and_then(|r| r.get("direction"))
            .and_then(Item::as_str)
            == Some("two_way");
        let stores = self.source(&path)?.get("stores")?;
        let mut matched = (0..)
            .map_while(|i| stores.get(i))
            .filter(|r| r.get("name").and_then(Item::as_str) == Some(name));
        let decl = matched.next()?;
        if matched.next().is_some() {
            return None;
        }
        Some(
            decl.get("direction")
                .and_then(Item::as_str)
                .map_or(default, |d| d == "two_way"),
        )
    }
    fn deferred(&mut self) -> Vec<Value> {
        let mut deferred = vec![];
        for (unit, path) in self.units.clone() {
            let Some(doc) = self.source(&path) else {
                continue;
            };
            for section in ["stores", "effects"] {
                let Some(decls) = doc.get(section) else {
                    continue;
                };
                for decl in (0..).map_while(|n| decls.get(n)) {
                    let Some(o) = decl
                        .span()
                        .and_then(|s| position(&path, doc.raw(), s.start))
                    else {
                        continue;
                    };
                    deferred.push(json!({"unit":unit,"name":decl.get("name").and_then(Item::as_str),"declaration":section,"status":"deferred","check":"plugin_contract","origin":o}));
                }
            }
        }
        deferred
    }
    // A few OS checks return only the offending path. Link it to a declaration only
    // for errors about that role, and only when there is one literal match in the repo.
    fn path_origin(&mut self, path: &Path, code: &str) -> Option<Value> {
        let role = match code {
            "E_SOURCE_TYPE" | "E_SOURCE_ESCAPE" | "E_TEXT_ENCODING" => "source",
            "E_FILE_MODE"
            | "E_LINK_POLICY"
            | "E_NATIVE_PERMISSIONS"
            | "E_TARGET_HARDLINK"
            | "E_TARGET_TYPE"
            | "E_TARGET_CHANGED"
            | "E_ISOLATED_WRITE_ESCAPE"
            | "E_LOCAL_DRIFT"
            | "E_SHARED_FORMAT"
            | "E_OWNER_CONFLICT"
            | "E_VERIFY" => "target",
            _ => return None,
        };
        let home = self.home.clone();
        let mut found = None;
        for manifest in self.units.values().cloned().collect::<BTreeSet<_>>() {
            let Some(doc) = self.source(&manifest) else {
                continue;
            };
            let Some(rs) = doc.get("resources") else {
                continue;
            };
            for r in (0..).map_while(|i| rs.get(i)) {
                let Some(field) = r.get(role).or_else(|| {
                    if role == "source" {
                        r.get("template")
                    } else {
                        None
                    }
                }) else {
                    continue;
                };
                let Some(literal) = field.as_str() else {
                    continue;
                };
                let resolved = if role == "source" {
                    manifest.parent()?.join(literal)
                } else if let Some(rel) = literal
                    .strip_prefix("${home}/")
                    .or_else(|| literal.strip_prefix("~/"))
                {
                    let Some(home) = home.as_ref() else {
                        continue;
                    };
                    home.join(rel)
                } else {
                    PathBuf::from(literal)
                };
                if resolved == path {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(position(&manifest, doc.raw(), field.span()?.start)?);
                }
            }
        }
        found
    }
    fn origin(&mut self, v: &Value) -> Option<Value> {
        let id = field(v, "id").unwrap_or("");
        let unit = field(v, "unit").or_else(|| id.split_once('/').map(|x| x.0));
        let path = unit.and_then(|u| self.units.get(u)).cloned().or_else(|| {
            field(v, "manifest")
                .or_else(|| field(v, "file"))
                .map(PathBuf::from)
        })?;
        let code = field(v, "code");
        if code == Some("E_MANIFEST_INVALID")
            && let Some(stamp) = self.reads.get(&path)
        {
            return (!stamp.changed).then(|| stamp.invalid.clone()).flatten();
        }
        if matches!(
            code,
            Some("E_MANIFEST_IO" | "E_MANIFEST_ESCAPE" | "E_MANIFEST_TYPE")
        ) {
            let mut names = self.units.iter().filter(|(_, p)| **p == path);
            let name = names.next()?.0.clone();
            if names.next().is_some() {
                return None;
            }
            let root = self.root.clone();
            let doc = self.source(&root)?;
            return position(
                &root,
                doc.raw(),
                doc.get("units")?.get(&name)?.span()?.start,
            );
        }
        if !self.units.values().any(|p| p == &path) && path != self.root {
            return self.path_origin(&path, code?);
        }
        let home = self.home.clone();
        let doc = self.source(&path)?;
        let root = doc.as_item();
        let mut node = match code {
            Some("E_REPO_ID") => root.get("repo_id"),
            Some("E_UNIT_NAME") => root.get("unit")?.get("name"),
            Some("E_FEATURE_DUPLICATE") => root.get("features")?.get("optional"),
            _ => None,
        };
        node = resource(root, v, home.as_deref()).or(node);
        let parsed = field(v, "atom").and_then(|s| serde_json::from_str::<Value>(s).ok());
        let selector = v.get("selector").or(parsed.as_ref());
        if let Some(decl) = node
            && let Some(fields) = selector.and_then(|s| s["Field"].as_array())
            && let Some(field) = decl.get("set").and_then(|set| {
                fields
                    .iter()
                    .try_fold(set, |node, field| node.get(field.as_str()?))
            })
        {
            node = Some(field);
        }
        let parts = id.split('/').collect::<Vec<_>>();
        if let [_, kind, name, ..] = parts.as_slice()
            && matches!(*kind, "store" | "effect")
        {
            let declarations = root.get(if *kind == "store" {
                "stores"
            } else {
                "effects"
            })?;
            let mut matches = (0..)
                .map_while(|i| declarations.get(i))
                .filter(|t| t.get("name").and_then(Item::as_str) == Some(*name));
            let decl = matches.next()?;
            if matches.next().is_some() {
                return None;
            }
            node = Some(decl);
            if let [_, "store", _, hash] = parts.as_slice()
                && let Some(values) = decl.get("values").and_then(Item::as_table_like)
            {
                node = values
                    .iter()
                    .find(|(k, _)| digest(k.as_bytes()) == *hash)
                    .map(|(_, v)| v)
                    .or(node);
            }
        }
        position(&path, doc.raw(), node?.span()?.start)
    }
}

fn argv(cli: &Cli, only: Option<&str>, tail: &[&str]) -> Vec<String> {
    let (command, tail) = tail.split_first().expect("a resolution has a command");
    let mut a = vec!["situ".into(), (*command).into(), "--json".into()];
    let mut option = |key: &str, value: &str| {
        if value.starts_with('-') {
            a.push(format!("{key}={value}"));
        } else {
            a.extend([key.into(), value.into()]);
        }
    };
    for (k, v) in [
        ("--repo", Some(&cli.repo)),
        ("--home", cli.home.as_ref()),
        ("--state-dir", cli.state_dir.as_ref()),
    ] {
        if let Some(p) = v {
            option(k, &p.display().to_string());
        }
    }
    for f in &cli.feature {
        option("--feature", f);
    }
    if let Some(p) = &cli.profile {
        option("--profile", p);
    }
    if let Some(id) = only {
        option("--only", id);
    }
    a.extend(tail.iter().map(|s| s.to_string()));
    a
}
fn resolution(id: &str, policy: &str, args: Vec<String>) -> Value {
    json!({"id":id,"policy":policy,"argv":args})
}
fn preview_args(cli: &Cli, v: &Value, atom: Option<&str>, cmd: &[&str]) -> Vec<String> {
    let mut a = argv(cli, atom, cmd);
    let unit = field(v, "unit").or_else(|| field(v, "id")?.split_once('/').map(|p| p.0));
    let units: &[String] = match &cli.command {
        Command::Plan { units, .. }
        | Command::Status { units }
        | Command::Apply { units, .. }
        | Command::Pull { units, .. }
        | Command::PullDiff { units, .. }
        | Command::Watch { units, .. }
        | Command::Adopt { units, .. }
        | Command::Sync { units, .. }
        | Command::Health { units } => units,
        _ => &[],
    };
    if let Some(u) = unit {
        if u.starts_with('-') {
            a.push("--".into());
        }
        a.push(u.into());
    } else {
        if units.iter().any(|u| u.starts_with('-')) {
            a.push("--".into());
        }
        a.extend_from_slice(units);
    }
    a
}
fn remedies(cli: &Cli, v: &Value, sources: Option<&mut Sources>) -> Vec<Value> {
    let code = field(v, "code").unwrap_or("");
    let id = field(v, "id").or_else(|| field(v, "target"));
    let mut out = vec![];
    let mut add = |label, scope, tail: &[&str]| {
        let args = if matches!(tail.first(), Some(&"plan" | &"pull-diff")) {
            preview_args(cli, v, scope, tail)
        } else {
            argv(cli, scope, tail)
        };
        out.push(resolution(label, "ask_user", args))
    };
    match code {
        "E_CONFLICT"
        | "E_LOCAL_DRIFT"
        | "E_UNBASELINED"
        | "E_STORE_CONFLICT"
        | "E_STORE_LOCAL_DRIFT"
        | "E_STORE_UNBASELINED"
            if id.is_some()
                && v["withdrawn"] != true
                && !v.get("resource").is_some_and(Value::is_null) =>
        {
            if !(v["kind"] == "link" && v["base"].is_null()) {
                add("prefer-repo", id, &["plan", "--prefer-repo"]);
            }
            if v["pull_source"] != false
                && v["reversible"] != false
                && !(v["kind"] == "file" && v["local"].is_null())
                && v.get("pull").is_none_or(|p| !p.is_null())
                && field(v, "id")
                    .filter(|s| s.split('/').nth(1) == Some("store"))
                    .is_none_or(|id| sources.and_then(|s| s.store_can_pull(id)) == Some(true))
            {
                add("prefer-local", id, &["pull-diff", "--prefer-local"]);
            }
        }
        "E_PLAN_CHANGED" => match &cli.command {
            Command::Apply { .. } => {
                let mut tail = vec!["plan"];
                if cli.prefer_repo {
                    tail.push("--prefer-repo");
                }
                add("refresh-plan", cli.only.as_deref(), &tail);
            }
            Command::Pull { only_drift, .. } => {
                let mut tail = vec!["pull-diff"];
                if *only_drift {
                    tail.push("--only-drift");
                }
                if cli.prefer_local {
                    tail.push("--prefer-local");
                }
                add("refresh-pull-plan", cli.only.as_deref(), &tail);
            }
            Command::Sync { .. } => {
                add(
                    "refresh-sync-plan",
                    cli.only.as_deref(),
                    &["sync", "--plan"],
                );
            }
            _ => {}
        },
        "E_ADOPT_SIDE" => {
            if let Some(atom) = id.or_else(|| field(v, "file")) {
                add("review-baseline", Some(atom), &["plan"]);
            }
        }
        "E_WORKTREE_MISMATCH" => {
            if let Some(from) = field(v, "writer_worktree") {
                add("switch-writer", None, &["switch-writer", "--from", from]);
            }
        }
        "E_UNTRUSTED_REPO" => add("review-and-trust", None, &["trust"]),
        "E_PLUGIN_MISSING" => {
            add("restore-plugin", None, &["plugin", "sync"]);
            if let (Some(id), Some(d)) = (id, field(v, "receipt_digest")) {
                add(
                    "abandon-orphan",
                    None,
                    &["abandon-orphan", id, "--expect-receipt", d],
                );
            }
        }
        "E_STORE_OUTCOME_UNKNOWN" | "E_EFFECT_OUTCOME_UNKNOWN" | "E_CLEANUP_OUTCOME_UNKNOWN" => {
            if let (Some(id), Some(d)) = (
                id,
                field(&v["evidence"], "intent_digest").or_else(|| field(v, "intent_digest")),
            ) {
                for side in [
                    if code == "E_STORE_OUTCOME_UNKNOWN"
                        || (code == "E_CLEANUP_OUTCOME_UNKNOWN"
                            && id.split('/').nth(1) == Some("store"))
                    {
                        "committed"
                    } else {
                        "settled"
                    },
                    "not_committed",
                ] {
                    add(
                        side,
                        None,
                        &["confirm", id, "--outcome", side, "--expect-intent", d],
                    );
                }
            }
        }
        _ => {}
    }
    if out.is_empty() {
        if matches!(cli.command, Command::Validate | Command::Describe { .. })
            || code.starts_with("E_MANIFEST")
        {
            out.push(resolution(
                "validate-after-repair",
                "safe_auto",
                argv(cli, None, &["validate"]),
            ));
        } else {
            out.push(resolution(
                "inspect-after-repair",
                "ask_user",
                preview_args(
                    cli,
                    v,
                    id.or(cli.only.as_deref()),
                    if matches!(
                        cli.command,
                        Command::Pull { .. } | Command::PullDiff { .. } | Command::Watch { .. }
                    ) {
                        &["pull-diff"]
                    } else if matches!(cli.command, Command::Health { .. }) {
                        &["health"]
                    } else {
                        &["plan"]
                    },
                ),
            ));
        }
    }
    out
}
fn approval(cli: &Cli, out: &Value, status: u8) -> Option<Value> {
    if status != 0 || out["worktree_mismatch"] == true {
        return None;
    }
    let d = field(out, "plan_digest")?;
    let (cmd, units, drift) = match &cli.command {
        Command::Plan { units, .. } => ("apply", units, false),
        Command::Sync {
            plan: true, units, ..
        } => ("sync", units, false),
        Command::PullDiff {
            units, only_drift, ..
        } => ("pull", units, *only_drift),
        Command::Watch {
            units,
            pull_drift: false,
            ..
        } => ("pull", units, true),
        _ => return None,
    };
    let mut tail = vec![cmd];
    if cli.prefer_repo {
        tail.push("--prefer-repo");
    }
    if cli.prefer_local {
        tail.push("--prefer-local");
    }
    if drift {
        tail.push("--only-drift");
    }
    tail.extend(["--expect-plan", d]);
    if units.iter().any(|u| u.starts_with('-')) {
        tail.push("--");
    }
    tail.extend(units.iter().map(String::as_str));
    Some(resolution(
        cmd,
        "ask_user",
        argv(cli, cli.only.as_deref(), &tail),
    ))
}

// Warnings and health replies can contain arbitrary strings supplied by a plugin.
// A plugin may have read a much larger physical target than the owned atom.
fn sanitize(out: &mut Value, sources: &mut Option<Sources>) {
    // Even a digest can disclose a low-entropy preference. Keep the plan digest opaque;
    // it was computed before rendering and remains the only write approval token.
    for key in ["files", "atoms", "items"] {
        if let Some(rows) = out.get_mut(key).and_then(Value::as_array_mut) {
            for row in rows {
                if row.get("local").is_some()
                    && sources.as_mut().and_then(|s| s.sensitive(row)) != Some(false)
                {
                    for key in ["base", "repo", "local", "desired"] {
                        if let Some(v) = row.get_mut(key).filter(|v| !v.is_null()) {
                            *v = json!("[redacted]");
                        }
                    }
                    row["redacted"] = json!(true);
                }
            }
        }
    }

    if let Some(plugins) = out.get_mut("plugins").and_then(Value::as_array_mut) {
        for plugin in plugins {
            if field(plugin, "src").is_some_and(|s| {
                s.contains(['?', '#'])
                    || s.split_once("://").is_some_and(|(_, authority)| {
                        authority.split('/').next().is_some_and(|a| a.contains('@'))
                    })
            }) {
                plugin["src"] = json!("[redacted]");
            }
        }
    }
    if let Some(a) = out.get_mut("warnings").and_then(Value::as_array_mut) {
        for w in a {
            let mut public = pick(w, &["id", "code"]);
            if !field(w, "code").is_some_and(|s| {
                s.starts_with("W_")
                    && s.len() <= 80
                    && s.bytes()
                        .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
            }) {
                public["code"] = json!("W_PLUGIN_WARNING");
            }
            if public["code"] == "W_EFFECT_ACTION_CHANGED" {
                public["message"] = json!(
                    "The action changed. Review its version before requesting another activation."
                );
            } else if w.get("message").is_some() {
                public["message"] = json!("[redacted]");
            }
            *w = public;
        }
    }
    if let Some(a) = out.get_mut("checks").and_then(Value::as_array_mut) {
        for item in a {
            if let Some(check) = item.get_mut("check") {
                let status = field(check, "status")
                    .filter(|s| {
                        matches!(
                            *s,
                            "ok" | "available"
                                | "not_checked"
                                | "no_health_check"
                                | "blocked"
                                | "pending"
                                | "unavailable"
                                | "skipped"
                                | "healthy"
                                | "unhealthy"
                        )
                    })
                    .unwrap_or("reported")
                    .to_owned();
                *check = json!({"status":status});
                item["status"] = json!(status);
                if status == "blocked" && item["code"].is_null() {
                    item["code"] = json!("E_HEALTH_BLOCKED");
                }
            }
        }
    }
    for k in ["live", "pull", "apply"] {
        if let Some(v) = out.get_mut(k) {
            sanitize(v, sources);
        }
    }
}

fn collect(
    out: &Value,
    phase: &str,
    items: &mut Vec<Value>,
    warnings: &mut Vec<Value>,
    unchanged: &mut usize,
) {
    let mut push = |mut v: Value| {
        let action = field(&v, "action")
            .or_else(|| field(&v, "decision"))
            .or_else(|| field(&v, "status"))
            .map(str::to_owned);
        if v["code"].is_null()
            && let Some(a) = &action
            && a.starts_with("E_")
        {
            v["code"] = json!(a);
        }
        if action.as_deref() == Some("ok") && v["code"].is_null() {
            *unchanged += 1;
            return;
        }
        if v["status"].is_null() {
            v["status"] = if field(&v, "code").is_some_and(|c| c.ends_with("OUTCOME_UNKNOWN")) {
                json!("outcome_unknown")
            } else if !v["code"].is_null() {
                json!("blocked")
            } else {
                json!(action.as_deref().unwrap_or("reported"))
            };
        }
        items.push(v);
    };
    let pull_atoms = out
        .pointer("/pull/atoms")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let pulled_file = |target: Option<&str>| -> bool {
        target.is_some_and(|t| {
            pull_atoms.iter().any(|a| {
                a["action"] == "pull"
                    && a.get("target").and_then(Value::as_str) == Some(t)
                    && a.get("atom").is_none()
            })
        })
    };
    let pulled_shared = |target: &str, atom: &str| -> bool {
        pull_atoms.iter().any(|a| {
            a["action"] == "pull"
                && a.get("target").and_then(Value::as_str) == Some(target)
                && a.get("atom").and_then(Value::as_str) == Some(atom)
        })
    };
    let pulled_live = |id: Option<&str>| -> bool {
        id.is_some_and(|id| {
            pull_atoms
                .iter()
                .any(|a| a["action"] == "pull" && a.get("id").and_then(Value::as_str) == Some(id))
        })
    };
    for v in list(out, "files") {
        if field(v, "action") == Some("E_LOCAL_DRIFT") && pulled_file(field(v, "target")) {
            continue;
        }
        push(pick(
            v,
            &[
                "unit",
                "target",
                "resource",
                "kind",
                "base",
                "local",
                "desired",
                "action",
                "backup",
                "pull_source",
                "redacted",
            ],
        ));
    }
    for key in ["items", "atoms", "blocked", "checks"] {
        for v in list(out, key) {
            push(v.clone());
        }
    }
    if let Some(groups) = out["shared"].as_object() {
        for (p, g) in groups {
            for (atom_key, op) in g["atoms"].as_object().into_iter().flatten() {
                if field(op, "action") == Some("E_LOCAL_DRIFT") && pulled_shared(p, atom_key) {
                    continue;
                }
                let mut item = pick(
                    op,
                    &[
                        "id",
                        "unit",
                        "resource",
                        "selector",
                        "action",
                        "withdrawn",
                        "pull",
                        "reversible",
                        "base",
                        "local",
                        "desired",
                    ],
                );
                item["target"] = json!(p);
                push(item);
            }
        }
    }
    let live = &out["live"];
    for key in ["jobs", "removals"] {
        for j in list(live, key) {
            if key == "jobs"
                && field(j, "decision") == Some("E_LOCAL_DRIFT")
                && pulled_live(field(j, "id"))
            {
                continue;
            }
            let mut item = pick(
                j,
                &[
                    "id",
                    "stage",
                    "action",
                    "decision",
                    "plugin",
                    "intent_digest",
                ],
            );
            if let Some(d) = j
                .pointer("/evidence/intent_digest")
                .filter(|v| v.is_string())
            {
                item["intent_digest"] = d.clone();
            }
            if let Some(issue) =
                list(live, "issues").find(|i| i["id"] == j["id"] && i["code"] == j["decision"])
                && let Some(obj) = issue.as_object()
            {
                item.as_object_mut().unwrap().extend(obj.clone());
            }
            push(item);
        }
    }
    for i in list(live, "issues") {
        if !list(live, "jobs").any(|j| i["id"] == j["id"] && i["code"] == j["decision"]) {
            push(i.clone());
        }
    }
    if out.get("code").is_some()
        && !["items", "blocked"]
            .iter()
            .any(|key| list(out, key).any(|v| v["code"] == out["code"] && v["file"] == out["file"]))
    {
        push(pick(
            out,
            &[
                "code",
                "io_kind",
                "file",
                "origin",
                "resource",
                "unit",
                "id",
                "target",
                "receipt_digest",
                "intent_digest",
                "writer_worktree",
                "manifest",
            ],
        ));
    }
    for v in list(out, "mapped") {
        let mut item = if v.is_object() {
            v.clone()
        } else {
            json!({"target":v})
        };
        item["status"] = if out["preview"] == true || list(out, "blocked").next().is_some() {
            json!("mapped")
        } else {
            json!("recorded")
        };
        push(item);
    }
    for (key, status) in [("abandoned", "abandoned"), ("confirmed", "confirmed")] {
        if let Some(id) = field(out, key) {
            let mut item = pick(out, &["outcome"]);
            item["id"] = json!(id);
            item["status"] = json!(status);
            push(item);
        }
    }
    for p in list(out, "completed") {
        if !list(out, "items").any(|i| i["id"] == *p || i["target"] == *p || i["file"] == *p) {
            push(json!({"target":p,"status":if phase=="pull"{"pulled"}else{"completed"}}));
        }
    }
    warnings.extend(list(out, "warnings").chain(list(live, "warnings")).cloned());
    if out["worktree_mismatch"] == true {
        warnings.push(json!({"code":"W_WORKTREE_MISMATCH","message":"This repository is not the registered writer for this state directory."}));
    }
    for k in ["pull", "apply"] {
        if out[k].is_object() {
            collect(&out[k], k, items, warnings, unchanged);
        }
    }
}
pub(crate) fn report(cli: &Cli, mut output: Value, status: u8) -> Value {
    if !output.is_object() {
        output = json!({"result":output});
    }
    let mut sources = Sources::new(cli);
    sanitize(&mut output, &mut sources);
    let mut items = vec![];
    let mut warnings = vec![];
    let mut unchanged = 0;
    collect(
        &output,
        if matches!(
            cli.command,
            Command::Pull { .. }
                | Command::Watch {
                    pull_drift: true,
                    ..
                }
        ) {
            "pull"
        } else {
            "apply"
        },
        &mut items,
        &mut warnings,
        &mut unchanged,
    );

    if matches!(cli.command, Command::Validate)
        && output.get("units").is_some()
        && let Some(s) = sources.as_mut()
    {
        items.extend(s.deferred());
    }
    for v in items.iter_mut().chain(&mut warnings) {
        if v["origin"].is_null()
            && let Some(o) = sources.as_mut().and_then(|s| s.origin(v))
        {
            v["origin"] = o;
        }
        if field(v, "code").is_some_and(|s| s.starts_with("E_")) {
            v["resolutions"] = json!(remedies(cli, v, sources.as_mut()));
            if output["code"] == v["code"] && output["file"] == v["file"] {
                for key in ["origin", "resolutions"] {
                    if !v[key].is_null() {
                        output[key] = v[key].clone();
                    }
                }
            }
        }
    }
    if !items.is_empty()
        && let Some(approval) = approval(cli, &output, status)
    {
        output["resolutions"] = json!([approval]);
    }
    let mut counts = BTreeMap::new();
    for item in &items {
        *counts
            .entry(field(item, "status").unwrap_or("reported"))
            .or_insert(0usize) += 1;
    }
    output["summary"] = json!({"exit_code":status,"outcome":match status{0=>"success",1 if items.iter().any(|i|matches!(field(i,"status"),Some("applied"|"pruned"|"pulled"|"acknowledged"|"removed"|"completed"|"recorded"|"released")))=>"partial",1=>"failed",2=>"pending",3=>"blocked",_=>"failed"},"items":items.len(),"unchanged":unchanged,"warnings":warnings.len(),"by_status":counts});
    output["items"] = json!(items);
    output["warnings"] = json!(warnings);
    output
}
