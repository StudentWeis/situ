use super::*;

fn record(l: &mut Ledger, p: &Path, g: &Group, key: &str, op: &Op, base: String, created: bool) {
    l.shared
        .entry(p.into())
        .or_insert_with(|| Claims {
            format: g.format,
            lock: g.lock.clone(),
            atoms: BTreeMap::new(),
        })
        .atoms
        .insert(
            key.into(),
            Owner {
                unit: op.unit.clone(),
                selector: op.selector.clone(),
                base: Some(base),
                on_remove: op.on_remove,
                created,
            },
        );
}
impl Groups {
    pub(in crate::engine) fn retain_only(&mut self, only: &str) -> usize {
        let mut count = 0;
        self.0.retain(|_, g| {
            g.atoms.retain(|_, a| a.id == only);
            count += g.atoms.len();
            !g.atoms.is_empty()
        });
        count
    }
    /// Called under the state and application locks, with a candidate ledger. Caller
    /// persists it only if no atom in the complete adoption plan was blocked.
    pub(in crate::engine) fn adopt(
        &self,
        next: &mut Ledger,
        from_local: bool,
        from_repo: bool,
        only: Option<&str>,
    ) -> R<(Vec<Value>, Vec<Value>)> {
        let mut mapped = vec![];
        let mut issues = vec![];
        for (p, g) in &self.0 {
            for (k, op) in &g.atoms {
                if op.withdrawn || op.action == "skipped" || only.is_some_and(|s| s != op.id) {
                    continue;
                }
                let (local, _, _) = op
                    .edit(g.format, &read_doc(p)?, None)
                    .map_err(|_| err("E_SHARED_FORMAT", p))?;
                let hash = fingerprint(&local);
                if local.as_ref().map(|_| hash.clone()) != op.local {
                    return Err(err("E_TARGET_CHANGED", p));
                }
                let base = if from_local {
                    hash
                } else if from_repo || hash == op.desired {
                    op.desired.clone()
                } else {
                    issues.push(json!({"id":op.id,"file":p,"code":"E_ADOPT_SIDE"}));
                    continue;
                };
                record(next, p, g, k, op, base, op.created && op.base.is_some());
                mapped.push(json!({"id":op.id,"file":p}));
            }
        }
        Ok((mapped, issues))
    }
    /// Old hashes use a different envelope. Convert only if a current semantic
    /// value is a witness for the old hash; never invent a baseline from drift.
    pub(in crate::engine) fn import_doter(
        &self,
        next: &mut Ledger,
        path: &Path,
        unit: &str,
        legacy_key: &str,
        legacy_hash: &str,
        prune: Option<&Value>,
    ) -> R<Option<Value>> {
        let Some(g) = self.0.get(path) else {
            return Ok(None);
        };
        for (k, a) in &g.atoms {
            if a.unit != unit || a.withdrawn || a.legacy_key().as_deref() != Some(legacy_key) {
                continue;
            }
            let local = a
                .edit(g.format, &read_doc(path)?, None)
                .map_err(|_| err("E_SHARED_FORMAT", path))?
                .0;
            if local.as_ref().map(|_| fingerprint(&local)) != a.local {
                return Err(err("E_TARGET_CHANGED", path));
            }
            let base = [&a.value, &local]
                .into_iter()
                .find(|v| a.legacy_hash(v).as_deref() == Some(legacy_hash))
                .map(fingerprint);
            let Some(base) = base.filter(|b| a.base.as_ref().is_none_or(|old| old == b)) else {
                return Ok(None);
            };
            let flag = match a.selector {
                Selector::Keyed { .. } => "created_entry",
                Selector::Member { .. } => "created_element",
                _ => "",
            };
            let created = prune
                .and_then(|p| p.get("meta"))
                .and_then(|m| m.get(flag))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            record(next, path, g, k, a, base, created);
            return Ok(Some(json!({"file":path,"id":a.id})));
        }
        Ok(None)
    }
}
impl Op {
    fn legacy_key(&self) -> Option<String> {
        match &self.selector {
            Selector::Block { marker, .. } => Some(format!("block:{marker}")),
            Selector::Field(path) => Some(format!("patch:{}", json!(path))),
            Selector::Member { path, .. } => Some(format!(
                "patch:{}:{}",
                json!(path),
                digest(self.value.as_ref()?.to_string().as_bytes())
            )),
            Selector::Keyed {
                path, key, field, ..
            } => {
                // doter hashes serde's struct field order, not a sorted JSON map.
                #[derive(Serialize)]
                struct Merge<'a> {
                    mode: &'static str,
                    match_key: &'a str,
                    match_hash: String,
                    field_path: &'a [String],
                }
                let id = self.origin.as_ref()?.id.as_ref()?;
                let s = Merge {
                    mode: "merge_by",
                    match_key: key,
                    match_hash: digest(id.to_string().as_bytes()),
                    field_path: field,
                };
                Some(format!(
                    "patch:{}:merge:{}",
                    json!(path),
                    digest(&serde_json::to_vec(&s).ok()?)
                ))
            }
            Selector::KeyedOrder { .. } => None,
        }
    }
    fn legacy_hash(&self, v: &Option<Value>) -> Option<String> {
        match &self.selector {
            Selector::Block { .. } => Some(digest(v.as_ref()?.as_str()?.as_bytes())),
            Selector::Member { .. } => v.as_ref().map(|_| "present".into()),
            _ => v
                .as_ref()
                .map(|v| digest(v.to_string().as_bytes()))
                .or_else(|| self.value.is_none().then(|| "unset".into())),
        }
    }
}
