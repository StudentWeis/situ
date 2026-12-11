use situ_core::document::{self, Format, Selector, fingerprint};
mod lists;
mod ownership;
use lists::{List, Origin};
mod pull;
use super::*;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub(super) enum Declaration {
    Whole(Resource),
    Fragment(Fragment),
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Fragment {
    #[serde(rename = "type")]
    kind: FragmentKind,
    target: paths::Target,
    lock_strategy: Option<Lock>,
    direction: Option<Direction>,
    #[serde(default)]
    if_missing: IfMissing,
    #[serde(default)]
    when: Condition,
    on_remove: Option<OnRemove>,
    source: Option<String>,
    content: Option<String>,
    marker: Option<String>,
    #[serde(default)]
    legacy_markers: Vec<document::Legacy>,
    #[serde(default)]
    adopt_lines: Vec<String>,
    #[serde(default)]
    lists: Vec<List>,
    comment_prefix: Option<String>,
    format: Option<Format>,
    #[schemars(with = "Option<BTreeMap<String,Value>>")]
    set: Option<toml::Table>,
    #[serde(default)]
    unset_paths: Vec<Vec<String>>,
    #[serde(default)]
    null_paths: Vec<Vec<String>>,
    #[serde(default)]
    replace_paths: Vec<Vec<String>>,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    sensitive: bool,
    #[serde(default)]
    backup: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Direction {
    OneWay,
    TwoWay,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum FragmentKind {
    Block,
    Patch,
}
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum IfMissing {
    #[default]
    Create,
    Skip,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Lock {
    file: String,
    #[serde(default)]
    create: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    #[serde(default)]
    created: bool,
    unit: String,
    selector: Selector,
    base: Option<String>,
    on_remove: OnRemove,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claims {
    format: Format,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lock: Option<PathBuf>,
    atoms: BTreeMap<String, Owner>,
}
#[derive(Serialize)]
struct Op {
    id: String,
    resource: Option<usize>,
    order: usize,
    whole_object: bool,
    withdrawn: bool,
    created: bool,
    #[serde(skip)]
    if_missing: IfMissing,
    #[serde(skip)]
    origin: Option<Origin>,
    #[serde(skip)]
    adoption: document::Adoption,
    migration: Option<String>,
    unit: String,
    pull: Option<usize>,
    reversible: bool,
    selector: Selector,
    base: Option<String>,
    local: Option<String>,
    desired: String,
    on_remove: OnRemove,
    action: &'static str,
    #[serde(skip)]
    value: Option<Value>,
    #[serde(skip)]
    private: bool,
    #[serde(skip)]
    sensitive: bool,
    #[serde(skip)]
    backup: bool,
}
#[derive(Serialize)]
pub(super) struct Group {
    format: Format,
    #[serde(skip_serializing_if = "Option::is_none")]
    lock: Option<PathBuf>,
    #[serde(skip)]
    lock_create: bool,
    atoms: BTreeMap<String, Op>,
}
#[derive(Default, Serialize)]
pub(super) struct Groups(BTreeMap<PathBuf, Group>);
fn validate_key(v: &[String], p: &Path) -> R<()> {
    if v.is_empty() || v.iter().any(|x| x.is_empty()) {
        Err(err("E_FIELD_PATH", p))
    } else {
        Ok(())
    }
}
fn physical(p: &Path) -> R<Option<((u64, u128), u64)>> {
    match metadata(p)? {
        None => Ok(None),
        Some(m) if m.is_file() => disk(situ_pal::file_identity(p), p).map(Some),
        _ => Err(err("E_TARGET_TYPE", p)),
    }
}
fn read_doc(p: &Path) -> R<String> {
    // Reparse points and non-regular final entries are not configuration documents.
    physical(p)?;
    String::from_utf8(current(p, Kind::File)?.unwrap_or_default())
        .map_err(|_| err("E_TEXT_ENCODING", p))
}
fn expand_fields(value: &mut Value, env: &Env, dir: &Path) -> R<()> {
    match value {
        Value::String(s) => *s = env.expand(s, dir, 0)?,
        Value::Array(values) => {
            for v in values {
                expand_fields(v, env, dir)?
            }
        }
        Value::Object(values) => {
            for v in values.values_mut() {
                expand_fields(v, env, dir)?
            }
        }
        _ => (),
    }
    Ok(())
}
fn flatten(
    path: Vec<String>,
    v: Value,
    whole: &[Vec<String>],
    out: &mut Vec<(Selector, Option<Value>)>,
) {
    if !whole.contains(&path)
        && let Value::Object(obj) = &v
        && !obj.is_empty()
    {
        for (k, child) in obj {
            let mut key = path.clone();
            key.push(k.clone());
            flatten(key, child.clone(), whole, out);
        }
        return;
    }
    out.push((Selector::Field(path), Some(v)))
}
impl Fragment {
    pub(super) fn target_spec(&self) -> &paths::Target {
        &self.target
    }
    pub(super) fn condition(&self) -> &Condition {
        &self.when
    }
    pub(super) fn static_error(&self) -> Option<&'static str> {
        if self
            .lock_strategy
            .as_ref()
            .is_some_and(|l| l.file.is_empty())
        {
            return Some("E_SHARED_LOCK_REQUIRED");
        }
        if let Some(e) = self.lists.iter().find_map(List::static_error) {
            return Some(e);
        }
        if self
            .unset_paths
            .iter()
            .chain(&self.null_paths)
            .chain(&self.replace_paths)
            .any(|p| p.is_empty() || p.iter().any(String::is_empty))
        {
            return Some("E_FIELD_PATH");
        }
        match self.kind {
            FragmentKind::Block
                if self
                    .marker
                    .as_ref()
                    .is_none_or(|m| m.is_empty() || m.contains(['\r', '\n']))
                    || self.source.is_some() == self.content.is_some()
                    || self.set.is_some()
                    || !self.lists.is_empty()
                    || !self.null_paths.is_empty()
                    || !self.unset_paths.is_empty()
                    || !self.replace_paths.is_empty()
                    || self.format.is_some() =>
            {
                Some("E_BLOCK")
            }
            FragmentKind::Patch
                if self.format.is_none_or(|f| f == Format::Text)
                    || (self.format == Some(Format::Ini)
                        && (!self.lists.is_empty() || !self.null_paths.is_empty()))
                    || self.content.is_some()
                    || self.source.is_some()
                    || self.comment_prefix.is_some()
                    || !self.adopt_lines.is_empty()
                    || !self.legacy_markers.is_empty()
                    || self.marker.is_some() =>
            {
                Some("E_PATCH")
            }
            _ => None,
        }
    }
    pub(super) fn collect(
        self,
        env: &Env,
        root: &Root,
        ledger: &Ledger,
        location: (&str, usize),
        dir: &Path,
        groups: &mut Groups,
    ) -> R<()> {
        let (unit, index) = location;
        let reversible = self.source.is_none()
            && !self.content.as_ref().is_some_and(|s| s.contains("${"))
            && !self
                .set
                .as_ref()
                .is_some_and(|t| t.to_string().contains("${"));
        let pull = match self.direction {
            Some(Direction::TwoWay) => true,
            Some(Direction::OneWay) => false,
            None => root.defaults.direction.as_deref() == Some("two_way"),
        }
        .then_some(index);
        if !self.when.enabled(root, ledger, dir)? {
            return Ok(());
        }
        let p = self.target.resolve(env, dir, |p| {
            ledger
                .shared
                .get(p)
                .is_some_and(|c| c.atoms.values().any(|a| a.unit == unit))
        })?;
        let (lock, lock_create) = match self.lock_strategy {
            Some(l) => {
                if l.file.is_empty() {
                    return Err(err("E_SHARED_LOCK_REQUIRED", &p));
                }
                (Some(env.path(&l.file, dir)?), l.create)
            }
            None => (None, false),
        };
        let mut defs = vec![];
        let mut origins = BTreeMap::new();
        let adoption = document::Adoption::new(
            self.legacy_markers,
            self.adopt_lines,
            self.marker.as_deref(),
            self.comment_prefix.as_deref(),
        )
        .map_err(|_| err("E_BLOCK_ADOPTION", dir))?;
        let format = match self.kind {
            FragmentKind::Block => {
                if !self.lists.is_empty()
                    || self.format.is_some()
                    || self.set.is_some()
                    || !self.unset_paths.is_empty()
                    || !self.null_paths.is_empty()
                    || !self.replace_paths.is_empty()
                {
                    return Err(err("E_BLOCK", dir));
                }
                let marker = self.marker.ok_or_else(|| err("E_MARKER", dir))?;
                let prefix = self.comment_prefix.unwrap_or_else(|| "#".into());
                if [&marker, &prefix].iter().any(|s| {
                    s.is_empty()
                        || s.contains(['\n', '\r', '\0'])
                        || s.contains(" >>> ")
                        || s.contains(" <<< ")
                }) {
                    return Err(err("E_MARKER", dir));
                }
                let text = match (self.content, self.source) {
                    (Some(s), None) => env.expand(&s, dir, 0)?,
                    (None, Some(s)) => {
                        let raw = dir.join(env.expand(&s, dir, 0)?);
                        let src = disk(raw.canonicalize(), &raw)?;
                        if !src.starts_with(&env.repo) || !src.is_file() {
                            return Err(err("E_SOURCE_TYPE", &src));
                        }
                        disk(fs::read_to_string(&src), &src)?
                    }
                    _ => return Err(err("E_RESOURCE_SOURCE", dir)),
                };
                let normalized = text
                    .strip_prefix('\u{feff}')
                    .unwrap_or(&text)
                    .replace("\r\n", "\n");
                let body = normalized.strip_suffix('\n').unwrap_or(&normalized);
                if body.contains('\0') || document::contains_block_marker(body, &prefix) {
                    return Err(err("E_BLOCK_BODY", dir));
                }
                defs.push((
                    Selector::Block { marker, prefix },
                    Some(Value::String(body.into())),
                ));
                Format::Text
            }
            FragmentKind::Patch => {
                if self.marker.is_some()
                    || self.content.is_some()
                    || self.source.is_some()
                    || self.comment_prefix.is_some()
                {
                    return Err(err("E_PATCH", dir));
                }
                let fmt = self
                    .format
                    .filter(|f| *f != Format::Text)
                    .ok_or_else(|| err("E_FORMAT", dir))?;
                if cfg!(target_os = "macos") && p.extension().is_some_and(|s| s == "plist") {
                    return Err(err("E_NATIVE_PREFERENCES", &p));
                }
                for (k, v) in self.set.unwrap_or_default() {
                    let mut v = serde_json::to_value(v).map_err(|_| err("E_PATCH_VALUE", dir))?;
                    expand_fields(&mut v, env, dir)?;
                    flatten(vec![k], v, &self.replace_paths, &mut defs)
                }
                for path in &self.replace_paths {
                    if !defs
                        .iter()
                        .any(|(s, _)| s == &Selector::Field(path.clone()))
                    {
                        return Err(err("E_FIELD_PATH", dir));
                    }
                }
                if fmt == Format::Ini && !self.lists.is_empty() {
                    return Err(err("E_PATCH", dir));
                }
                for (i, list) in self.lists.into_iter().enumerate() {
                    list.compile(i, env, dir, &mut defs, &mut origins)?;
                }
                for key in self.unset_paths {
                    defs.push((Selector::Field(key), None))
                }
                for key in self.null_paths {
                    if matches!(fmt, Format::Toml | Format::Ini) {
                        return Err(err("E_PATCH_VALUE", dir));
                    }
                    defs.push((Selector::Field(key), Some(Value::Null)))
                }
                fmt
            }
        };
        let group = groups.0.entry(p.clone()).or_insert_with(|| Group {
            format,
            lock: lock.clone(),
            lock_create,
            atoms: BTreeMap::new(),
        });
        if group.format != format || group.lock != lock || group.lock_create != lock_create {
            return Err(err("E_OWNER_CONFLICT", &p));
        }
        for (selector, value) in defs {
            if let Selector::Field(k) = &selector {
                validate_key(k, dir)?
            }
            let key = serde_json::to_string(&selector).map_err(|_| err("E_FIELD_PATH", dir))?;
            if group
                .atoms
                .values()
                .any(|op| op.selector.overlaps(&selector))
            {
                return Err(err("E_OWNER_CONFLICT", &p));
            }
            let old = ledger.shared.get(&p);
            if let Some(old) = old
                && (old.lock != lock
                    || old.format != format
                    || old.atoms.iter().any(|(k, a)| {
                        selector.overlaps(&a.selector) && (k != &key || a.unit != unit)
                    }))
            {
                return Err(err("E_OWNER_CONFLICT", &p));
            }
            let origin = origins.remove(&key);
            let on_remove = origin
                .as_ref()
                .and_then(|o| o.on_remove)
                .or(self.on_remove)
                .unwrap_or(root.defaults.on_remove);
            let created = old.is_some_and(|c| {
                c.atoms
                    .iter()
                    .any(|(k, a)| (k == &key || selector.same_entry(&a.selector)) && a.created)
            });
            let base = old
                .and_then(|g| g.atoms.get(&key))
                .and_then(|a| a.base.clone());
            let id = atom_id(&p, &selector);
            let whole_object =
                matches!(&selector,Selector::Field(p) if self.replace_paths.contains(p));
            let order = group.atoms.len();
            let op_pull = if matches!(selector, Selector::KeyedOrder { .. }) {
                None
            } else {
                pull
            };
            group.atoms.insert(
                key,
                Op {
                    id,
                    order,
                    resource: Some(index),
                    whole_object,
                    withdrawn: false,
                    unit: unit.into(),
                    pull: op_pull,
                    reversible: reversible
                        && !matches!(selector, Selector::KeyedOrder { .. })
                        && origin.as_ref().is_none_or(|o| o.literal),
                    created,
                    if_missing: self.if_missing,
                    origin,
                    adoption: adoption.clone(),
                    migration: None,
                    selector,
                    base,
                    local: None,
                    desired: fingerprint(&value),
                    on_remove,
                    action: "inspect",
                    value,
                    private: self.private,
                    sensitive: self.sensitive,
                    backup: self.backup && !self.sensitive && !self.private,
                },
            );
        }
        Ok(())
    }
}
fn atom_id(p: &Path, s: &Selector) -> String {
    format!("fragment:{}", digest(json!([p, s]).to_string().as_bytes()))
}
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn overlap_opt(a: Option<&Path>, b: &Path) -> bool {
    a.is_some_and(|p| overlap(p, b))
}
impl Groups {
    pub(super) fn prepare(
        &mut self,
        env: &Env,
        ledger: &Ledger,
        others: &BTreeMap<String, Ledger>,
        rows: &[Row],
        active: impl Fn(&str) -> bool,
    ) -> R<()> {
        for (p, c) in &ledger.shared {
            for (k, a) in &c.atoms {
                if !active(&a.unit) {
                    continue;
                }
                let g = self.0.entry(p.clone()).or_insert_with(|| Group {
                    format: c.format,
                    lock: c.lock.clone(),
                    lock_create: false,
                    atoms: BTreeMap::new(),
                });
                g.atoms.entry(k.clone()).or_insert_with(|| Op {
                    id: atom_id(p, &a.selector),
                    order: usize::MAX,
                    resource: None,
                    whole_object: false,
                    withdrawn: true,
                    unit: a.unit.clone(),
                    pull: None,
                    reversible: false,
                    created: a.created,
                    if_missing: IfMissing::Create,
                    origin: None,
                    migration: None,
                    adoption: Default::default(),
                    selector: a.selector.clone(),
                    base: a.base.clone(),
                    local: None,
                    desired: fingerprint(&None),
                    on_remove: a.on_remove,
                    action: if a.on_remove == OnRemove::Prune
                        && !matches!(a.selector, Selector::KeyedOrder { .. })
                        && (!matches!(a.selector, Selector::Member { .. }) || a.created)
                    {
                        "remove"
                    } else {
                        "release"
                    },
                    value: None,
                    private: false,
                    sensitive: false,
                    backup: false,
                });
            }
        }
        for (p, g) in &self.0 {
            if std::iter::once(p).chain(g.lock.as_ref()).any(|k| {
                (env.isolated && !k.starts_with(&env.home))
                    || env.home.starts_with(k)
                    || overlap(k, &env.repo)
                    || overlap(k, &env.state)
                    || !situ_pal::entry(k).is_ok_and(|s| s == **k)
            }) {
                return Err(err("E_ISOLATED_WRITE_ESCAPE", p));
            }
            if rows
                .iter()
                .any(|r| overlap(&r.target, p) || overlap_opt(g.lock.as_deref(), &r.target))
                || ledger
                    .files
                    .keys()
                    .any(|k| overlap(k, p) || overlap_opt(g.lock.as_deref(), k))
                || self
                    .0
                    .iter()
                    .any(|(q, h)| (q != p && overlap(q, p)) || overlap_opt(h.lock.as_deref(), p))
                || ledger.shared.iter().any(|(q, h)| {
                    (q != p && overlap(q, p))
                        || overlap_opt(h.lock.as_deref(), p)
                        || overlap_opt(g.lock.as_deref(), q)
                })
                || others.values().any(|l| {
                    l.files
                        .keys()
                        .any(|q| overlap(q, p) || overlap_opt(g.lock.as_deref(), q))
                        || l.shared.iter().any(|(q, h)| {
                            overlap(p, q)
                                || overlap_opt(h.lock.as_deref(), p)
                                || overlap_opt(g.lock.as_deref(), q)
                        })
                })
            {
                return Err(err("E_OWNER_CONFLICT", p));
            }
        }
        for r in rows {
            if ledger
                .shared
                .iter()
                .chain(others.values().flat_map(|l| &l.shared))
                .any(|(p, g)| overlap(&r.target, p) || overlap_opt(g.lock.as_deref(), &r.target))
            {
                return Err(err("E_OWNER_CONFLICT", &r.target));
            }
        }
        for (p, g) in &mut self.0 {
            if g.atoms.values().all(|a| a.action == "release") {
                continue;
            }
            let exists_on_disk = physical(p)?.is_some();
            let text = if exists_on_disk {
                read_doc(p)?
            } else {
                String::new()
            };
            let prior = ledger.shared.get(p);
            let selectors = g
                .atoms
                .values()
                .map(|a| (&a.selector, Some(&a.adoption)))
                .chain(prior.into_iter().flat_map(|c| {
                    c.atoms
                        .iter()
                        .filter(|(k, _)| !g.atoms.contains_key(*k))
                        .map(|(_, a)| (&a.selector, None))
                }));
            document::disjoint(&text, selectors).map_err(|_| err("E_BLOCK_OVERLAP", p))?;
            let mut preview = text.clone();
            let mut ordered = g.atoms.iter_mut().collect::<Vec<_>>();
            ordered.sort_by_key(|(_, op)| op.order);
            for (key, op) in ordered {
                if op.action == "release" {
                    continue;
                }
                if !exists_on_disk && !op.withdrawn && op.if_missing == IfMissing::Skip {
                    op.action = "skipped";
                    continue;
                }
                let (old, _, exists) = op
                    .edit(g.format, &text, None)
                    .map_err(|_| err("E_SHARED_FORMAT", p))?;
                if op.origin.is_some() && !exists && op.base.is_none() {
                    op.created = true;
                }
                op.migration = op
                    .adoption
                    .proof(&text, &op.selector)
                    .map_err(|_| err("E_BLOCK_ADOPTION", p))?;
                let hash = fingerprint(&old);
                op.local = old.is_some().then(|| hash.clone());
                if op.action == "remove" {
                    op.action = if old.is_none() {
                        "forget"
                    } else if op.base.as_ref() == Some(&hash) {
                        "prune"
                    } else {
                        "E_LOCAL_DRIFT"
                    };
                } else {
                    let local = if old.is_some() || op.base.is_some() || op.value.is_none() {
                        Some(&hash)
                    } else {
                        None
                    };
                    op.action = match compare(&op.desired, op.base.as_ref(), local) {
                        Difference::Equal { repair_base: false }
                            if prior
                                .and_then(|c| c.atoms.get(key))
                                .is_some_and(|a| a.on_remove == op.on_remove) =>
                        {
                            "ok"
                        }
                        Difference::Equal { .. } => "record",
                        Difference::Create | Difference::RepoUpdate => "publish",
                        Difference::Conflict => "E_CONFLICT",
                        Difference::LocalDrift => "E_LOCAL_DRIFT",
                        Difference::Unbaselined => "E_UNBASELINED",
                    };
                }
                if env.prefer_repo
                    && !op.withdrawn
                    && matches!(op.action, "E_CONFLICT" | "E_UNBASELINED" | "E_LOCAL_DRIFT")
                {
                    op.action = "publish";
                }
                if op.migration.is_some()
                    && (matches!(op.action, "ok" | "record")
                        || (op.action == "E_UNBASELINED" && op.adoption.pins(&old)))
                {
                    op.action = "publish";
                }
                if op.private
                    && exists_on_disk
                    && !disk(situ_pal::is_private(p), p)?
                    && matches!(op.action, "ok" | "record")
                {
                    op.action = "publish";
                }
                if matches!(op.action, "publish" | "prune") {
                    preview = op
                        .edit(g.format, &preview, Some(&op.value))
                        .map_err(|_| err("E_SHARED_FORMAT", p))?
                        .1;
                }
            }
            if g.changes_target() {
                check_replace(p)?;
            }
            if let Some(lock) = &g.lock
                && g.atoms
                    .values()
                    .any(|a| matches!(a.action, "record" | "publish" | "prune" | "forget"))
            {
                check_lock(lock, g.lock_create)?;
            }
        }
        Ok(())
    }
    /// An effect watching a managed document observes the selected semantic fields,
    /// not window state or unrelated application fields in that document.
    pub(super) fn projected_hashes(&self) -> BTreeMap<PathBuf, String> {
        self.0
            .iter()
            .map(|(p, g)| {
                let fields = g
                    .atoms
                    .iter()
                    .filter(|(_, op)| {
                        !matches!(op.action, "release" | "forget" | "prune" | "skipped")
                    })
                    .map(|(k, op)| (k, &op.desired))
                    .collect::<BTreeMap<_, _>>();
                (p.clone(), digest(json!(fields).to_string().as_bytes()))
            })
            .collect()
    }
    pub(super) fn observed_hashes(
        &self,
        watched: impl Fn(&Path) -> bool,
    ) -> R<BTreeMap<PathBuf, String>> {
        self.0
            .iter()
            .filter(|(p, _)| watched(p))
            .map(|(p, g)| {
                let doc = read_doc(p)?;
                let mut fields = BTreeMap::new();
                for (k, op) in &g.atoms {
                    if !matches!(op.action, "release" | "forget" | "prune" | "skipped") {
                        let (old, _, _) = op
                            .edit(g.format, &doc, None)
                            .map_err(|_| err("E_SHARED_FORMAT", p))?;
                        fields.insert(k, fingerprint(&old));
                    }
                }
                Ok((p.clone(), digest(json!(fields).to_string().as_bytes())))
            })
            .collect()
    }
    pub(super) fn merge(&mut self, other: Self) -> R<()> {
        for (p, g) in other.0 {
            match self.0.entry(p.clone()) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(g);
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    let current = o.get_mut();
                    if current.lock != g.lock
                        || current.lock_create != g.lock_create
                        || current.format != g.format
                    {
                        return Err(err("E_OWNER_CONFLICT", &p));
                    }
                    for (k, op) in g.atoms {
                        if current
                            .atoms
                            .values()
                            .any(|a| a.selector.overlaps(&op.selector))
                        {
                            return Err(err("E_OWNER_CONFLICT", &p));
                        }
                        current.atoms.insert(k, op);
                    }
                }
            }
        }
        Ok(())
    }
    pub(super) fn pending_units(&self) -> BTreeSet<&str> {
        self.0
            .values()
            .flat_map(|g| g.atoms.values())
            .filter(|op| matches!(op.action, "publish" | "prune"))
            .map(|op| op.unit.as_str())
            .collect()
    }
    pub(super) fn blocked(&self) -> bool {
        self.0
            .values()
            .any(|g| g.atoms.values().any(|a| a.action.starts_with("E_")))
    }
    pub(super) fn pending(&self) -> bool {
        self.0.values().any(Group::changes_target)
    }
    pub(super) fn changed(&self) -> bool {
        self.0.values().any(|g| {
            g.atoms
                .values()
                .any(|a| !matches!(a.action, "ok" | "skipped"))
        })
    }
    pub(super) fn locks(&self) -> R<Vec<File>> {
        let mut requested: BTreeMap<&PathBuf, bool> = BTreeMap::new();
        for g in self.0.values().filter(|g| {
            g.atoms
                .values()
                .any(|a| !matches!(a.action, "ok" | "release" | "skipped"))
        }) {
            if let Some(lock) = &g.lock {
                let slot = requested.entry(lock).or_insert(false);
                *slot |= g.lock_create;
            }
        }
        requested
            .into_iter()
            .map(|(p, create)| {
                check_lock(p, create)?;
                if create {
                    directory(p.parent().ok_or_else(|| err("E_TARGET", p))?, true)?;
                }
                disk(situ_pal::acquire_lock(p, create), p)
            })
            .collect()
    }
    pub(super) fn reserve(&self, l: &mut Ledger) {
        for (p, g) in &self.0 {
            if g.atoms
                .values()
                .all(|a| matches!(a.action, "ok" | "skipped"))
            {
                continue;
            }
            let c = l.shared.entry(p.clone()).or_insert_with(|| Claims {
                format: g.format,
                lock: g.lock.clone(),
                atoms: BTreeMap::new(),
            });
            for (k, a) in &g.atoms {
                if a.action == "skipped" {
                    continue;
                }
                c.atoms.entry(k.clone()).or_insert_with(|| Owner {
                    unit: a.unit.clone(),
                    selector: a.selector.clone(),
                    base: None,
                    on_remove: a.on_remove,
                    created: a.created,
                });
            }
        }
    }
    pub(super) fn diffs(&self) -> R<Vec<Value>> {
        let mut out = Vec::new();
        for (p, g) in &self.0 {
            if !g.changes_target() {
                continue;
            }
            if g.atoms.values().any(|a| a.private || a.sensitive) {
                out.push(json!({"target": p, "redacted": true}));
                continue;
            }
            let before = if physical(p)?.is_some() {
                read_doc(p)?
            } else {
                String::new()
            };
            let mut after = before.clone();
            let mut ordered = g
                .atoms
                .values()
                .filter(|a| matches!(a.action, "publish" | "prune"))
                .collect::<Vec<_>>();
            ordered.sort_by_key(|op| op.order);
            for op in ordered {
                if let Ok((_, next, _)) = op.edit(g.format, &after, Some(&op.value)) {
                    after = next;
                }
            }
            if let Some(unified) = situ_core::diff::unified(
                &format!("local:{}", p.display()),
                &format!("planned:{}", p.display()),
                &before,
                &after,
                3,
            ) {
                out.push(json!({"target": p, "unified": unified}));
            }
        }
        Ok(out)
    }
    pub(super) fn commit(
        &self,
        env: &Env,
        id: &str,
        l: &mut Ledger,
        done: &mut Vec<PathBuf>,
        backups: &mut Vec<PathBuf>,
        backup_run: &mut Option<PathBuf>,
    ) -> R<()> {
        for (p, g) in &self.0 {
            if g.atoms
                .values()
                .all(|a| matches!(a.action, "ok" | "skipped"))
            {
                continue;
            }
            if g.atoms
                .values()
                .any(|a| !matches!(a.action, "release" | "skipped"))
            {
                if disk(situ_pal::entry(p), p)? != *p {
                    return Err(err("E_TARGET_CHANGED", p));
                }
                let prior = physical(p)?;
                let before_text = read_doc(p)?;
                let mut text = before_text.clone();
                document::disjoint(
                    &text,
                    l.shared[p]
                        .atoms
                        .iter()
                        .map(|(k, a)| (&a.selector, g.atoms.get(k).map(|op| &op.adoption))),
                )
                .map_err(|_| err("E_BLOCK_OVERLAP", p))?;
                let mut ordered = g
                    .atoms
                    .values()
                    .filter(|a| !matches!(a.action, "release" | "skipped"))
                    .collect::<Vec<_>>();
                ordered.sort_by_key(|op| op.order);
                for op in &ordered {
                    if op
                        .adoption
                        .proof(&before_text, &op.selector)
                        .map_err(|_| err("E_BLOCK_ADOPTION", p))?
                        != op.migration
                    {
                        return Err(err("E_TARGET_CHANGED", p));
                    }
                    let (old, _, _) = op
                        .edit(g.format, &before_text, None)
                        .map_err(|_| err("E_SHARED_FORMAT", p))?;
                    if old.as_ref().map(|_| fingerprint(&old)) != op.local {
                        return Err(err("E_TARGET_CHANGED", p));
                    }
                }
                for op in ordered {
                    let change = matches!(op.action, "publish" | "prune").then_some(&op.value);
                    if change.is_some() {
                        let (_, next, _) = op
                            .edit(g.format, &text, change)
                            .map_err(|_| err("E_SHARED_FORMAT", p))?;
                        text = next;
                    }
                }
                if g.changes_target() {
                    check_replace(p)?;
                    let m = metadata(p)?;
                    if prior != physical(p)? || disk(situ_pal::entry(p), p)? != *p {
                        return Err(err("E_TARGET_CHANGED", p));
                    }
                    let want_private = g.atoms.values().any(|a| a.private);
                    let want_backup =
                        !want_private && g.atoms.values().any(|a| a.backup) && m.is_some();
                    if want_backup {
                        backups.push(control::backup_bytes(
                            env,
                            p,
                            before_text.as_bytes(),
                            backup_run,
                        )?);
                    }
                    directory(p.parent().ok_or_else(|| err("E_TARGET", p))?, true)?;
                    let publish_mode = if want_private {
                        situ_pal::PublishMode::Private
                    } else if let Some(meta) = &m {
                        situ_pal::PublishMode::Exact(meta.permissions())
                    } else {
                        situ_pal::PublishMode::Default
                    };
                    disk(
                        situ_pal::publish(p, text.as_bytes(), m.is_some(), publish_mode),
                        p,
                    )?;
                }
                let actual = read_doc(p)?;
                for op in g
                    .atoms
                    .values()
                    .filter(|a| !matches!(a.action, "release" | "skipped"))
                {
                    let (v, _, _) = op
                        .edit(g.format, &actual, None)
                        .map_err(|_| err("E_VERIFY", p))?;
                    if fingerprint(&v) != op.desired {
                        return Err(err("E_VERIFY", p));
                    }
                }
            }
            let c = l.shared.get_mut(p).ok_or_else(|| err("E_LEDGER", p))?;
            for (k, a) in &g.atoms {
                if a.action == "skipped" {
                    continue;
                }
                if matches!(a.action, "prune" | "release" | "forget") {
                    c.atoms.remove(k);
                } else if let Some(owner) = c.atoms.get_mut(k) {
                    owner.created = a.created;
                    owner.base = Some(a.desired.clone());
                    owner.on_remove = a.on_remove;
                }
            }
            if c.atoms.is_empty() {
                l.shared.remove(p);
            }
            save(env, id, l)?;
            done.push(p.clone());
        }
        Ok(())
    }
}
impl Op {
    fn edit(
        &self,
        fmt: Format,
        text: &str,
        change: Option<&Option<Value>>,
    ) -> anyhow::Result<(Option<Value>, String, bool)> {
        let normalized = self.adoption.normalize(text, &self.selector)?;
        document::edit(
            fmt,
            &normalized,
            &self.selector,
            change,
            self.origin.as_ref().and_then(|o| o.id.as_ref()),
            self.created,
        )
    }
}
impl Group {
    fn changes_target(&self) -> bool {
        self.atoms
            .values()
            .any(|a| matches!(a.action, "publish" | "prune"))
    }
}
fn check_lock(p: &Path, create: bool) -> R<()> {
    match metadata(p)? {
        None if create => Ok(()),
        Some(m) if m.is_file() => {
            if !disk(situ_pal::is_owned_lock_file(p), p)? {
                return Err(err("E_SHARED_LOCK_REQUIRED", p));
            }
            check_replace(p)
        }
        Some(_) => Err(err("E_TARGET_TYPE", p)),
        None => Err(err("E_SHARED_LOCK_REQUIRED", p)),
    }
}
fn check_replace(p: &Path) -> R<()> {
    if let Some(m) = metadata(p)? {
        if !m.is_file() {
            return Err(err("E_TARGET_TYPE", p));
        }
        if disk(situ_pal::file_identity(p), p)?.1 != 1 {
            return Err(err("E_TARGET_HARDLINK", p));
        }
    }
    Ok(())
}

#[cfg(test)]
mod watch_observation_tests {
    use super::*;

    #[test]
    fn unrelated_effect_does_not_inspect_an_unwatched_document() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("inaccessible-settings");
        // A directory in place of the document makes an accidental read fail
        // deterministically regardless of the platform or the caller's UID.
        fs::create_dir(&path).unwrap();
        let groups = Groups(BTreeMap::from([(
            path.clone(),
            Group {
                format: Format::Json,
                lock: Some(tmp.path().join("app.lock")),
                lock_create: false,
                atoms: BTreeMap::new(),
            },
        )]));
        assert!(groups.observed_hashes(|p| p != path).unwrap().is_empty());
        assert!(groups.observed_hashes(|p| p == path).is_err());
    }
}
