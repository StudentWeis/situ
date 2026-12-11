use super::*;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct List {
    path: Vec<String>,
    mode: Mode,
    #[serde(alias = "key", alias = "by")]
    match_key: Option<String>,
    #[serde(default)]
    order: Option<Order>,
    on_remove: Option<OnRemove>,
    #[schemars(with = "Vec<Value>")]
    values: Vec<toml::Value>,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Replace,
    Union,
    MergeBy,
}
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Order {
    #[default]
    Preserve,
    DeclaredFirst,
}
pub(super) struct Origin {
    pub list: usize,
    pub id: Option<Value>,
    pub literal: bool,
    pub on_remove: Option<OnRemove>,
}
impl List {
    pub(super) fn static_error(&self) -> Option<&'static str> {
        if self.path.is_empty() || self.path.iter().any(String::is_empty) {
            return Some("E_FIELD_PATH");
        }
        if matches!(self.mode, Mode::MergeBy) != self.match_key.is_some()
            || self.match_key.as_ref().is_some_and(String::is_empty)
            || (self.order.is_some() && !matches!(self.mode, Mode::MergeBy))
        {
            return Some("E_LIST_KEY");
        }
        if let Some(key) = &self.match_key {
            let mut ids = BTreeSet::new();
            for row in &self.values {
                let Some(t) = row.as_table() else {
                    return Some("E_LIST_KEY");
                };
                let Some(id) = t
                    .get(key)
                    .filter(|v| v.is_bool() || v.is_integer() || v.is_float() || v.is_str())
                else {
                    return Some("E_LIST_KEY");
                };
                if t.len() < 2 {
                    return Some("E_EMPTY_MERGE");
                }
                if !ids.insert(id.to_string()) {
                    return Some("E_LIST_KEY");
                }
            }
        }
        None
    }
    pub(super) fn compile(
        self,
        list: usize,
        env: &Env,
        dir: &Path,
        defs: &mut Vec<(Selector, Option<Value>)>,
        origins: &mut BTreeMap<String, Origin>,
    ) -> R<()> {
        if let Some(code) = self.static_error() {
            return Err(err(code, dir));
        }
        let key = self.match_key.as_deref();
        let order = self.order.unwrap_or_default();
        let mut values =
            serde_json::to_value(self.values).map_err(|_| err("E_PATCH_VALUE", dir))?;
        let literal = !values.to_string().contains("${");
        expand_fields(&mut values, env, dir)?;
        let mut add = |s: Selector, v: Value, id: Option<Value>| -> R<()> {
            let k = serde_json::to_string(&s).map_err(|_| err("E_FIELD_PATH", dir))?;
            if origins
                .insert(
                    k,
                    Origin {
                        list,
                        id,
                        literal,
                        on_remove: self.on_remove,
                    },
                )
                .is_some()
            {
                return Err(err("E_OWNER_CONFLICT", dir));
            }
            defs.push((s, Some(v)));
            Ok(())
        };
        if matches!(self.mode, Mode::Replace) {
            return add(Selector::Field(self.path), values, None);
        }
        let mut seen = BTreeSet::new();
        let mut declared_ids = Vec::new();
        for v in values.as_array().ok_or_else(|| err("E_PATCH_VALUE", dir))? {
            if let Some(key) = key {
                let id = v
                    .get(key)
                    .filter(|v| v.is_string() || v.is_boolean() || v.is_number())
                    .ok_or_else(|| err("E_LIST_KEY", dir))?;
                let hash = fingerprint(&Some(id.clone()));
                if !seen.insert(hash.clone()) {
                    return Err(err("E_LIST_KEY", dir));
                }
                declared_ids.push(id.clone());
                let mut obj = v.as_object().ok_or_else(|| err("E_LIST_KEY", dir))?.clone();
                obj.remove(key);
                if obj.is_empty() {
                    return Err(err("E_EMPTY_MERGE", dir));
                }
                for (k, v) in obj {
                    let mut children = vec![];
                    flatten(vec![k], v, &[], &mut children);
                    for (s, v) in children {
                        if let (Selector::Field(field), Some(v)) = (s, v) {
                            validate_key(&field, dir)?;
                            add(
                                Selector::Keyed {
                                    path: self.path.clone(),
                                    key: key.into(),
                                    id: hash.clone(),
                                    field,
                                },
                                v,
                                Some(id.clone()),
                            )?;
                        }
                    }
                }
            } else {
                let hash = fingerprint(&Some(v.clone()));
                add(
                    Selector::Member {
                        path: self.path.clone(),
                        hash,
                    },
                    v.clone(),
                    None,
                )?;
            }
        }
        if let Some(key) = key
            && order == Order::DeclaredFirst
            && !declared_ids.is_empty()
        {
            add(
                Selector::KeyedOrder {
                    path: self.path,
                    key: key.into(),
                },
                json!({"order": declared_ids, "prefix": true}),
                Some(Value::Array(declared_ids)),
            )?;
        }
        Ok(())
    }
}
