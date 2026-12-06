use super::*;
use toml_edit::{DocumentMut, Item};

use crate::engine::reverse::git_idle;

pub(in crate::engine) struct PullPlan {
    pub(in crate::engine) atoms: Vec<Value>,
    pub(in crate::engine) blocked: Vec<Value>,
    diffs: Vec<Value>,
    edits: BTreeMap<PathBuf, Rewrite>,
    stores: live::Reverse,
}
struct Rewrite {
    before: Vec<u8>,
    doc: DocumentMut,
    write: bool,
    baselines: Vec<(PathBuf, String, String)>,
}
fn json_literal(v: &toml_edit::Value) -> anyhow::Result<Value> {
    let t: toml::Table = toml::from_str(&format!("v = {v}"))?;
    Ok(serde_json::to_value(&t["v"])?)
}
fn rewrite_literal(
    resource: &mut toml_edit::Table,
    op: &Op,
    local: Option<&Value>,
) -> anyhow::Result<()> {
    use anyhow::{Context, bail, ensure};
    let slot = if let Some(origin) = &op.origin {
        let list = resource
            .get_mut("lists")
            .and_then(Item::as_array_of_tables_mut)
            .and_then(|a| a.get_mut(origin.list))
            .context("list")?;
        let values = list
            .get_mut("values")
            .and_then(Item::as_value_mut)
            .context("values")?;
        match &op.selector {
            Selector::Field(_) => values,
            Selector::Member { hash, .. } => {
                ensure!(local.is_none(), "union drift");
                let arr = values.as_array_mut().context("array")?;
                let mut found = None;
                for (i, v) in arr.iter().enumerate() {
                    if fingerprint(&Some(json_literal(v)?)) == *hash {
                        ensure!(found.replace(i).is_none(), "ambiguous member");
                    }
                }
                arr.remove(found.context("member")?);
                return Ok(());
            }
            Selector::Keyed { key, id, field, .. } => {
                let arr = values.as_array_mut().context("array")?;
                let mut found = None;
                for (i, v) in arr.iter().enumerate() {
                    let k = v
                        .as_inline_table()
                        .and_then(|t| t.get(key))
                        .context("key")?;
                    if fingerprint(&Some(json_literal(k)?)) == *id {
                        ensure!(found.replace(i).is_none(), "ambiguous identity");
                    }
                }
                let mut v = arr.get_mut(found.context("identity")?).context("row")?;
                for k in field {
                    v = v
                        .as_inline_table_mut()
                        .and_then(|t| t.get_mut(k))
                        .context("field")?;
                }
                v
            }
            _ => bail!("unsupported list selector"),
        }
    } else {
        match &op.selector {
            Selector::Block { .. } => resource
                .get_mut("content")
                .and_then(Item::as_value_mut)
                .context("literal block")?,
            Selector::Field(field) => {
                let mut slot = resource.get_mut("set").context("set")?;
                for k in field {
                    slot = slot.get_mut(k).context("field")?;
                }
                slot.as_value_mut().context("literal")?
            }
            _ => bail!("unsupported selector"),
        }
    };
    let local = local.context("deleted")?;
    let repo = op.value.as_ref().context("missing declaration")?;
    ensure!(
        std::mem::discriminant(local) == std::mem::discriminant(repo)
            && !local.is_null()
            && !local.to_string().contains("${"),
        "lossy pull"
    );
    // Expanding an empty object in set/merge_by would change which fields are owned.
    ensure!(!local.is_object() || op.whole_object, "object ownership");
    if matches!(op.selector, Selector::Block { .. }) {
        let old = slot.as_str().context("body")?.replace("\r\n", "\n");
        ensure!(
            Some(old.strip_suffix('\n').unwrap_or(&old)) == repo.as_str(),
            "manifest changed"
        );
    } else {
        ensure!(json_literal(slot)? == *repo, "manifest changed");
    }
    let mut v = local.clone();
    if let Selector::Block { prefix, .. } = &op.selector {
        let body = local.as_str().context("body")?;
        ensure!(
            !document::contains_block_marker(body, prefix),
            "embedded marker"
        );
        if slot.as_str().is_some_and(|s| s.ends_with('\n')) || body.ends_with('\n') {
            v = Value::String(format!("{body}\n"));
        }
    }
    let mut new = serde::Serialize::serialize(&v, toml_edit::ser::ValueSerializer::new())?;
    ensure!(json_literal(&new)? == v, "unrepresentable literal");
    *new.decor_mut() = slot.decor().clone();
    *slot = new;
    Ok(())
}
fn safe_manifest(repo: &Path, p: &Path) -> R<()> {
    if !p.starts_with(repo) || disk(situ_pal::entry(p), p)? != p {
        return Err(err("E_MANIFEST_ESCAPE", p));
    }
    check_replace(p)?;
    Ok(())
}
impl Groups {
    pub(in crate::engine) fn pull_plan(
        &self,
        env: &Env,
        root: &Root,
        ledger: &Ledger,
        selection: &[String],
        only: bool,
    ) -> R<PullPlan> {
        let stores = live::reverse(env, root, ledger, selection, only)?;
        let mut edits: BTreeMap<PathBuf, Rewrite> = BTreeMap::new();
        let mut atoms = stores.atoms.clone();
        let mut blocked = stores.blocked.clone();
        let mut diffs = stores.diffs.clone();
        for (target, g) in &self.0 {
            for (key, op) in &g.atoms {
                let Some(index) = op.pull else { continue };
                match op.action {
                    "E_UNBASELINED" | "E_CONFLICT" if env.prefer_local && !only => (),
                    "E_UNBASELINED" | "E_CONFLICT" => {
                        blocked.push(json!({"unit":op.unit,"atom":key,"id":op.id,"target":target,"resource":index,"code":op.action}));
                        continue;
                    }
                    "E_LOCAL_DRIFT" => (),
                    "record" if !only => (),
                    _ => continue,
                }
                let path = env.repo.join(&root.units[&op.unit]).join("unit.toml");
                safe_manifest(&env.repo, &path)?;
                let value = op
                    .edit(g.format, &read_doc(target)?, None)
                    .map_err(|_| err("E_SHARED_FORMAT", target))?
                    .0;
                let hash = fingerprint(&value);
                if value.as_ref().map(|_| hash.clone()) != op.local {
                    return Err(err("E_TARGET_CHANGED", target));
                }
                let action = if op.action == "record" {
                    "record"
                } else {
                    "pull"
                };
                if action == "pull"
                    && (!op.reversible
                        || (value.as_ref().is_none_or(Value::is_null)
                            && !matches!(op.selector, Selector::Member { .. }))
                        || op.value.as_ref().is_none_or(Value::is_null))
                {
                    blocked.push(json!({"unit":op.unit,"atom":key,"id":op.id,"target":target,"resource":index,"code":"E_PULL_LOSSY"}));
                    continue;
                }
                let rewrite = rewrite_at(&mut edits, &env.repo, &path)?;
                if action == "pull" {
                    rewrite.write = true;
                    let resource = rewrite
                        .doc
                        .get_mut("resources")
                        .and_then(Item::as_array_of_tables_mut)
                        .and_then(|a| a.get_mut(index))
                        .ok_or_else(|| err("E_PULL_LOSSY", &path))?;
                    rewrite_literal(resource, op, value.as_ref())
                        .map_err(|_| err("E_PULL_LOSSY", &path))?;
                    if op.sensitive || op.private {
                        diffs.push(json!({"id": op.id, "target": target, "redacted": true}));
                    } else {
                        diffs.push(json!({
                            "id": op.id,
                            "target": target,
                            "manifest": path,
                            "repo_value": op.value,
                            "local_value": value
                        }));
                    }
                }
                rewrite
                    .baselines
                    .push((target.clone(), key.clone(), hash.clone()));
                atoms.push(json!({"id":op.id,"unit":op.unit,"resource":index,"atom":key,"target":target,"manifest":path,"base":op.base,"repo":op.desired,"local":hash,"action":action}));
            }
        }
        for path in stores.paths() {
            let rewrite = rewrite_at(&mut edits, &env.repo, &path)?;
            rewrite.write |= stores.edit(&path, &mut rewrite.doc)?;
        }
        for (p, r) in &edits {
            toml::from_str::<Unit>(&r.doc.to_string()).map_err(|_| err("E_MANIFEST_INVALID", p))?;
        }
        Ok(PullPlan {
            atoms,
            blocked,
            diffs,
            edits,
            stores,
        })
    }
}
impl PullPlan {
    pub(in crate::engine) fn diffs(&self) -> Vec<Value> {
        self.diffs.clone()
    }
    pub(in crate::engine) fn commit(
        self,
        groups: &Groups,
        env: &Env,
        root: &Root,
        ledger: &mut Ledger,
        done: &mut Vec<PathBuf>,
    ) -> R<()> {
        for (path, rewrite) in self.edits {
            {
                safe_manifest(&env.repo, &path)?;
                git_idle(&env.repo)?;
                let out = rewrite.doc.to_string();
                let before = std::str::from_utf8(&rewrite.before)
                    .map_err(|_| err("E_MANIFEST_INVALID", &path))?;
                let out = if before.contains("\r\n") {
                    out.replace("\r\n", "\n").replace('\n', "\r\n")
                } else {
                    out
                };
                toml::from_str::<Unit>(&out).map_err(|_| err("E_MANIFEST_INVALID", &path))?;
                let perm = disk(fs::metadata(&path), &path)?.permissions();
                if disk(fs::read(&path), &path)? != rewrite.before {
                    return Err(err("E_MANIFEST_CHANGED", &path));
                }
                if rewrite.write {
                    disk(
                        situ_pal::publish(
                            &path,
                            out.as_bytes(),
                            true,
                            situ_pal::PublishMode::Exact(perm),
                        ),
                        &path,
                    )?;
                }
                for (p, k, h) in rewrite.baselines {
                    let g = &groups.0[&p];
                    let op = &g.atoms[&k];
                    let target_path = p.clone();
                    let claims = ledger.shared.entry(p).or_insert_with(|| Claims {
                        format: g.format,
                        lock: g.lock.clone(),
                        atoms: BTreeMap::new(),
                    });
                    if matches!(op.selector, Selector::Member { .. }) && op.local.is_none() {
                        claims.atoms.remove(&k);
                        if claims.atoms.is_empty() {
                            ledger.shared.remove(&target_path);
                        }
                        continue;
                    }
                    claims.atoms.insert(
                        k,
                        Owner {
                            created: op.created,
                            selector: op.selector.clone(),
                            unit: op.unit.clone(),
                            on_remove: op.on_remove,
                            base: Some(h),
                        },
                    );
                }
                self.stores.record(&path, ledger);
                save(env, &root.repo_id, ledger)?;
            }
            done.push(path);
        }
        Ok(())
    }
}
fn rewrite_at<'a>(
    edits: &'a mut BTreeMap<PathBuf, Rewrite>,
    repo: &Path,
    p: &Path,
) -> R<&'a mut Rewrite> {
    safe_manifest(repo, p)?;
    match edits.entry(p.into()) {
        std::collections::btree_map::Entry::Occupied(e) => Ok(e.into_mut()),
        std::collections::btree_map::Entry::Vacant(e) => {
            let before = disk(fs::read(p), p)?;
            let text = std::str::from_utf8(&before).map_err(|_| err("E_MANIFEST_INVALID", p))?;
            let doc = text
                .parse::<DocumentMut>()
                .map_err(|_| err("E_MANIFEST_INVALID", p))?;
            Ok(e.insert(Rewrite {
                before,
                doc,
                write: false,
                baselines: Vec::new(),
            }))
        }
    }
}
