//! Embedded Lua 5.4 plugin runtime. Static commands must only access [`LUA_META`].
//! Construct the runtime with approvals from the trust ledger, not the current lockfile.
//! Resolve and arbitrate ownership across all resources before supplying filesystem grants.
use anyhow::{Context as _, Result, bail, ensure};
use mlua::{
    ChunkMode, Function, HookTriggers, Lua, LuaOptions, LuaSerdeExt, StdLib, Value, VmState,
};
use serde_json::Value as Json;
use situ_pack::{Cache, Lockfile, Snapshot};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    rc::Rc,
};
mod files;
mod library;
mod ports;
pub use files::{Claim, ClaimKind, plugin_path};
pub use library::{CommandOutput, CommandRequest, NativeRunner, Runner};
pub use ports::Port;
pub const LUA_META: &str = include_str!("../library/situ.lua");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Describe,
    Inspect,
    ReadBatch,
    Discover,
    WatchTargets,
    Health,
    Apply,
    ApplyBatch,
    Cleanup,
}
impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Describe => "describe",
            Self::Inspect => "inspect",
            Self::ReadBatch => "read_batch",
            Self::Discover => "discover",
            Self::WatchTargets => "watch_targets",
            Self::Health => "health",
            Self::Apply => "apply",
            Self::ApplyBatch => "apply_batch",
            Self::Cleanup => "cleanup",
        }
    }
    fn writes(self) -> bool {
        matches!(self, Self::Apply | Self::ApplyBatch | Self::Cleanup)
    }
}
/// All grants default to denied. `isolated_roots = Some(..)` disables every external command.
/// Only inject environment variables explicitly intended for this plugin.
#[derive(Default)]
pub struct Context<'a> {
    pub claims: Vec<Claim>,
    pub isolated_roots: Option<Vec<PathBuf>>,
    pub env: BTreeMap<String, String>,
    pub runner: Option<&'a dyn Runner>,
}
/// An approved snapshot is stable throughout a plan. Re-load/recheck approvals at commit time.
pub struct RuntimePath {
    local: Option<Rc<Snapshot>>,
    cache: Cache,
    locked: Lockfile,
}
impl RuntimePath {
    fn resolve(&self, package: &str) -> Result<(Rc<Snapshot>, &'static str)> {
        if let Some(local) = &self.local
            && local.get(&format!("{package}/init.lua")).is_some()
        {
            return Ok((local.clone(), ""));
        }
        for pin in &self.locked.plugins {
            let snap = self.cache.snapshot(pin)?;
            if snap.get(&format!("lua/{package}/init.lua")).is_some() {
                return Ok((Rc::new(snap), "lua/"));
            }
        }
        bail!("E_PLUGIN_MISSING: {package}")
    }
}
impl RuntimePath {
    /// `local_digest` is the approval for `<repo>/lua`, not a digest of the manifest.
    /// Remote digests require a separate approval in addition to a matching lock.
    pub fn load(
        repo: &Path,
        local_digest: Option<&str>,
        cache: &Cache,
        lock: &Lockfile,
        approved: &BTreeSet<String>,
    ) -> Result<Self> {
        let mut local = None;
        let path = repo.join("lua");
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                let s = Snapshot::read(&path)?;
                ensure!(
                    Some(s.digest().as_str()) == local_digest,
                    "E_UNTRUSTED_REPO: local lua tree"
                );
                local = Some(Rc::new(s));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        for p in &lock.plugins {
            ensure!(approved.contains(&p.tree_hash), "E_UNTRUSTED_REPO: pack");
        }
        Ok(Self {
            local,
            cache: cache.clone(),
            locked: lock.clone(),
        })
    }
    /// Execute one method in a fresh VM; no globals, modules or phase capabilities survive a call.
    /// A checkpoint callback must persist durably before returning. Errors never imply no write occurred.
    pub fn call(
        &self,
        name: &str,
        method: Method,
        request: &Json,
        ctx: &Context<'_>,
        checkpoint: Option<&mut dyn FnMut(Json) -> Result<()>>,
    ) -> Result<Json> {
        check_module(name)?;
        let mut names = name.split('.');
        let package = names.next().unwrap();
        let entry = if method == Method::Health {
            "health"
        } else {
            "init"
        };
        let (snap, prefix) = self.resolve(package)?;
        let path = format!("{prefix}{package}/{entry}.lua");
        let src = snap.get(&path).context("Lua entry missing")?;
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8,
            LuaOptions::default(),
        )?;
        lua.set_memory_limit(32 * 1024 * 1024)?;
        let budget = Cell::new(0);
        let exhausted = Rc::new(Cell::new(false));
        let hook_exhausted = exhausted.clone();
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(1000),
            move |_, _| {
                budget.set(budget.get() + 1);
                if budget.get() > 5000 {
                    hook_exhausted.set(true);
                    Err(error("Lua instruction limit"))
                } else {
                    Ok(VmState::Continue)
                }
            },
        )?;
        let env = lua.create_table()?;
        for key in [
            "assert", "error", "ipairs", "next", "pairs", "select", "tonumber", "tostring", "type",
            "rawequal", "rawget", "rawlen", "rawset", "table", "string", "math", "utf8",
            "_VERSION",
        ] {
            env.set(key, lua.globals().get::<Value>(key)?)?;
        }
        // Expose pcall/xpcall while preventing scripts from catching instruction-limit termination.
        let pcall_exhausted = exhausted.clone();
        env.set(
            "pcall",
            lua.create_function(move |lua, (f, args): (Function, mlua::MultiValue)| {
                if pcall_exhausted.get() {
                    return Err(error("Lua instruction limit"));
                }
                match f.call::<mlua::MultiValue>(args) {
                    Ok(vals) => {
                        let mut out = mlua::MultiValue::with_capacity(vals.len() + 1);
                        out.push_back(Value::Boolean(true));
                        for v in vals {
                            out.push_back(v);
                        }
                        Ok(out)
                    }
                    Err(err) => {
                        if pcall_exhausted.get() {
                            return Err(error("Lua instruction limit"));
                        }
                        let mut out = mlua::MultiValue::with_capacity(2);
                        out.push_back(Value::Boolean(false));
                        out.push_back(Value::String(lua.create_string(err.to_string())?));
                        Ok(out)
                    }
                }
            })?,
        )?;
        let xpcall_exhausted = exhausted.clone();
        env.set(
            "xpcall",
            lua.create_function(
                move |lua, (f, handler, args): (Function, Function, mlua::MultiValue)| {
                    if xpcall_exhausted.get() {
                        return Err(error("Lua instruction limit"));
                    }
                    match f.call::<mlua::MultiValue>(args) {
                        Ok(vals) => {
                            let mut out = mlua::MultiValue::with_capacity(vals.len() + 1);
                            out.push_back(Value::Boolean(true));
                            for v in vals {
                                out.push_back(v);
                            }
                            Ok(out)
                        }
                        Err(err) => {
                            if xpcall_exhausted.get() {
                                return Err(error("Lua instruction limit"));
                            }
                            let msg = lua.create_string(err.to_string())?;
                            let handled: Value = handler.call(msg)?;
                            if xpcall_exhausted.get() {
                                return Err(error("Lua instruction limit"));
                            }
                            let mut out = mlua::MultiValue::with_capacity(2);
                            out.push_back(Value::Boolean(false));
                            out.push_back(handled);
                            Ok(out)
                        }
                    }
                },
            )?,
        )?;
        let cache = lua.create_table()?;
        let loaded = env.clone();
        let snap = snap.clone();
        let base = prefix.to_string();
        let ns = package.to_owned();
        let loading = Rc::new(std::cell::RefCell::new(BTreeSet::new()));
        env.set(
            "require",
            lua.create_function(move |lua, module: String| {
                check_module(&module).map_err(error)?;
                if module.split('.').next() != Some(&ns) {
                    return Err(error("module outside plugin namespace"));
                }
                if let Some(v) = cache.raw_get::<Option<Value>>(module.as_str())? {
                    return Ok(v);
                }
                if !loading.borrow_mut().insert(module.clone()) {
                    return Err(error("recursive module"));
                }
                let stem = format!("{base}{}", module.replace('.', "/"));
                let src = snap
                    .get(&format!("{stem}.lua"))
                    .or_else(|| snap.get(&format!("{stem}/init.lua")))
                    .ok_or_else(|| error("module not found"))?;
                let v = lua
                    .load(src)
                    .set_name(&module)
                    .set_mode(ChunkMode::Text)
                    .set_environment(loaded.clone())
                    .eval::<Value>()?;
                loading.borrow_mut().remove(&module);
                cache.raw_set(module, v.clone())?;
                Ok(v)
            })?,
        )?;
        lua.scope(|scope| {
            let situ = library::base(&lua, ctx)?;
            let fs = files::reads(&lua)?;
            situ.set("fs", fs.clone())?;
            env.set("situ", situ.clone())?;
            let def = lua
                .load(src)
                .set_name(path)
                .set_mode(ChunkMode::Text)
                .set_environment(env)
                .eval::<Value>()?;
            if method == Method::Health
                && let Value::Function(f) = &def
            {
                library::commands(scope, &situ, ctx)?;
                return library::json(&lua, f.call(lua.to_value(request)?)?);
            }
            let Value::Table(mut def) = def else {
                return Err(error("plugin must return a table"));
            };
            if method != Method::Health {
                for key in names {
                    def = def.raw_get(key)?;
                }
            }
            if method == Method::Describe && def.raw_get::<Option<Function>>("describe")?.is_none()
            {
                let t = lua.create_table()?;
                for pair in def.pairs::<String, Value>() {
                    let (k, v) = pair?;
                    if !v.is_function() {
                        t.raw_set(k, v)?;
                    }
                }
                return library::json(&lua, Value::Table(t));
            }
            let f: Function = def.raw_get(method.name())?;
            if method != Method::Describe {
                library::commands(scope, &situ, ctx)?;
                if method.writes() {
                    files::writes(&lua, &fs, ctx)?;
                    if let Some(cb) = checkpoint {
                        let state = lua.create_table()?;
                        state.set(
                            "checkpoint",
                            scope.create_function_mut(move |lua, v| {
                                cb(library::json(lua, v)?).map_err(error)
                            })?,
                        )?;
                        situ.set("state", state)?;
                    }
                }
            }
            library::json(&lua, f.call(lua.to_value(request)?)?)
        })
        .map_err(Into::into)
    }
}
fn check_module(name: &str) -> Result<()> {
    if name.len() > 240
        || !name
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        bail!("invalid module name")
    }
    Ok(())
}
fn error(e: impl std::fmt::Display) -> mlua::Error {
    mlua::Error::RuntimeError(e.to_string())
}
