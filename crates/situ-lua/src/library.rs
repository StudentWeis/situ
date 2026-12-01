use super::{Context, error};
use anyhow::{Result, ensure};
use mlua::{Lua, LuaSerdeExt, Scope, Table, Value};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

// Do not expand a recursively shared Lua table into unbounded host memory.
pub(crate) fn json(lua: &Lua, value: Value) -> mlua::Result<Json> {
    fn visit(
        lua: &Lua,
        v: Value,
        depth: usize,
        left: &mut usize,
        active: &mut BTreeSet<usize>,
    ) -> mlua::Result<Json> {
        fn charge(left: &mut usize, n: usize) -> mlua::Result<()> {
            *left = left
                .checked_sub(n)
                .ok_or_else(|| error("plugin response too large"))?;
            Ok(())
        }
        charge(left, 32)?;
        if depth > 64 {
            return Err(error("plugin response too deep"));
        }
        Ok(match v {
            Value::Nil => Json::Null,
            Value::LightUserData(p) if p.0.is_null() => Json::Null,
            Value::Boolean(b) => b.into(),
            Value::Integer(n) => n.into(),
            Value::Number(n) => serde_json::Number::from_f64(n)
                .ok_or_else(|| error("non-finite number"))?
                .into(),
            Value::String(s) => {
                charge(left, s.as_bytes().len())?;
                s.to_str()?.to_owned().into()
            }
            Value::Table(t) => {
                let id = t.to_pointer() as usize;
                if !active.insert(id) {
                    return Err(error("cyclic plugin response"));
                }
                let mut obj = serde_json::Map::new();
                let mut arr = BTreeMap::new();
                let is_array = t.metatable().is_some_and(|m| m == lua.array_metatable());
                for pair in t.pairs::<Value, Value>() {
                    let (k, v) = pair?;
                    let v = visit(lua, v, depth + 1, left, active)?;
                    match k {
                        Value::Integer(n) if n > 0 => {
                            arr.insert(n, v);
                        }
                        Value::String(s) => {
                            charge(left, s.as_bytes().len())?;
                            obj.insert(s.to_str()?.to_owned(), v);
                        }
                        _ => return Err(error("invalid JSON key")),
                    }
                }
                active.remove(&id);
                if is_array || !arr.is_empty() {
                    if !obj.is_empty() || arr.keys().copied().ne(1..=arr.len() as i64) {
                        return Err(error("mixed or sparse Lua array"));
                    }
                    Json::Array(arr.into_values().collect())
                } else {
                    Json::Object(obj)
                }
            }
            _ => return Err(error("unsupported plugin response value")),
        })
    }
    visit(lua, value, 0, &mut (4 * 1024 * 1024), &mut BTreeSet::new())
}
pub(crate) fn base(lua: &Lua, ctx: &Context<'_>) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    for port in ["effector", "store"] {
        t.set(
            port,
            lua.create_function(move |_, v: Table| {
                v.raw_set("kind", port)?;
                Ok(v)
            })?,
        )?;
    }
    let types = lua.create_table()?;
    types.set(
        "empty_array",
        lua.create_function(|lua, ()| {
            let t = lua.create_table()?;
            t.set_metatable(Some(lua.array_metatable()))?;
            Ok(t)
        })?,
    )?;
    types.set(
        "empty_dict",
        lua.create_function(|lua, ()| lua.create_table())?,
    )?;
    types.set(
        "typed",
        lua.create_function(|lua, (k, v): (String, Value)| {
            let t = lua.create_table()?;
            t.set("type", k.clone())?;
            if k != "null" {
                t.raw_set("value", v)?;
            }
            let _: situ_protocol::TypedValue =
                serde_json::from_value(json(lua, Value::Table(t.clone()))?).map_err(error)?;
            Ok(t)
        })?,
    )?;
    for key in ["empty_array", "empty_dict", "typed"] {
        t.set(key, types.get::<Value>(key)?)?;
    }
    t.set("types", types)?;
    for format in ["json", "toml", "ini"] {
        let codec = lua.create_table()?;
        codec.set(
            "decode",
            lua.create_function(move |lua, s: String| {
                let v: Json = match format {
                    "json" => serde_json::from_str(&s).map_err(error)?,
                    "toml" => {
                        serde_json::to_value(toml::from_str::<toml::Value>(&s).map_err(error)?)
                            .map_err(error)?
                    }
                    _ => {
                        let doc = ini::Ini::load_from_str_noescape(&s).map_err(error)?;
                        let mut sections = BTreeMap::new();
                        for (k, p) in &doc {
                            let mut m = BTreeMap::new();
                            for (key, v) in p {
                                if m.insert(key, v).is_some() {
                                    return Err(error("duplicate INI key"));
                                }
                            }
                            if sections.insert(k.unwrap_or(""), m).is_some() {
                                return Err(error("duplicate INI section"));
                            }
                        }
                        serde_json::to_value(sections).map_err(error)?
                    }
                };
                lua.to_value(&v)
            })?,
        )?;
        codec.set(
            "encode",
            lua.create_function(move |lua, v: Value| {
                let v = json(lua, v)?;
                match format {
                    "json" => serde_json::to_string(&v).map_err(error),
                    "toml" => toml::to_string(&v).map_err(error),
                    _ => {
                        let sections: BTreeMap<String, BTreeMap<String, String>> =
                            serde_json::from_value(v).map_err(error)?;
                        let mut doc = ini::Ini::new();
                        for (section, p) in sections {
                            for (key, v) in p {
                                doc.set_to(
                                    (!section.is_empty()).then_some(section.clone()),
                                    key,
                                    v,
                                );
                            }
                        }
                        let mut out = Vec::new();
                        doc.write_to(&mut out).map_err(error)?;
                        String::from_utf8(out).map_err(error)
                    }
                }
            })?,
        )?;
        t.set(format, codec)?;
    }
    let h = lua.create_table()?;
    h.set(
        "blake3",
        lua.create_function(|_, s: mlua::String| {
            Ok(blake3::hash(&s.as_bytes()).to_hex().to_string())
        })?,
    )?;
    h.set(
        "sha256",
        lua.create_function(|_, s: mlua::String| {
            Ok(format!("{:x}", Sha256::digest(s.as_bytes())))
        })?,
    )?;
    h.set(
        "tree_digest",
        lua.create_function(|_, s: String| situ_pack::tree_digest(Path::new(&s)).map_err(error))?,
    )?;
    t.set("hash", h)?;
    let os = lua.create_table()?;
    os.set("sysname", std::env::consts::OS)?;
    os.set("arch", std::env::consts::ARCH)?;
    os.set("env", lua.to_value(&ctx.env)?)?;
    t.set("os", os)?;
    let health = lua.create_table()?;
    for level in ["ok", "warn", "error", "info"] {
        health.set(
            level,
            lua.create_function(move |lua, msg: String| {
                lua.to_value(&serde_json::json!({"level":level,"message":msg}))
            })?,
        )?;
    }
    t.set("health", health)?;
    Ok(t)
}
/// Explicit call to an authorized process backend; not a sandbox. Timeout in milliseconds.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CommandOptions {
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<String>,
    pub timeout: Option<u64>,
    pub elevate: bool,
}
#[derive(Debug)]
#[non_exhaustive]
pub struct CommandRequest {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub shim: bool,
    pub timeout: Duration,
    pub options: CommandOptions,
}
#[derive(Debug, Serialize)]
pub struct CommandOutput {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}
pub trait Runner {
    fn run(&self, request: CommandRequest) -> Result<CommandOutput>;
}
/// PAL-backed native runner. Elevated requests need a separately authenticated worker implementation.
pub struct NativeRunner;
impl Runner for NativeRunner {
    fn run(&self, r: CommandRequest) -> Result<CommandOutput> {
        ensure!(!r.options.elevate, "no elevation worker configured");
        let mut cmd = if r.shim {
            #[cfg(windows)]
            {
                use known_folders::{KnownFolder, get_known_folder_path};
                use std::os::windows::process::CommandExt;
                let shell = get_known_folder_path(KnownFolder::System)
                    .ok_or_else(|| anyhow::anyhow!("Windows system directory unavailable"))?
                    .join("cmd.exe");
                let mut c = Command::new(shell);
                let line = std::iter::once(
                    r.program
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF8 shim path"))?,
                )
                .chain(r.args.iter().map(String::as_str))
                .map(|s| format!("\"{s}\""))
                .collect::<Vec<_>>()
                .join(" ");
                c.raw_arg(format!("/d /v:off /s /c \"{line}\""));
                c
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("Windows shim unavailable")
            }
        } else {
            let mut c = Command::new(r.program);
            c.args(r.args);
            c
        };
        if let Some(p) = r.options.cwd {
            cmd.current_dir(p);
        }
        cmd.envs(r.options.env);
        let o = situ_pal::process::run_with_input(
            cmd,
            r.timeout,
            r.options.stdin.as_deref().map(str::as_bytes),
        )?;
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            o.status.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        Ok(CommandOutput {
            code: o.status.code(),
            signal,
            stdout: String::from_utf8(o.stdout)?,
            stderr: String::from_utf8(o.stderr)?,
        })
    }
}
pub(crate) fn commands<'s, 'e: 's>(
    scope: &'s Scope<'s, 'e>,
    t: &Table,
    ctx: &'e Context<'e>,
    write: bool,
) -> mlua::Result<()> {
    let run = move |lua: &Lua, argv: Vec<String>, opts: Option<Table>, shim: bool| {
        if ctx.isolated_roots.is_some() {
            return Err(error("E_ISOLATED_EXEC"));
        }
        let runner = ctx
            .runner
            .ok_or_else(|| error("external command not authorized"))?;
        let options: CommandOptions = match opts {
            Some(v) => serde_json::from_value(json(lua, Value::Table(v))?).map_err(error)?,
            None => CommandOptions::default(),
        };
        if options.elevate && (!write || !ctx.allow_elevation) {
            return Err(error("elevation not authorized"));
        }
        let ms = options.timeout.unwrap_or(30000);
        if !(1..=300000).contains(&ms) {
            return Err(error("timeout outside 1..300000ms"));
        }
        let mut args = argv.into_iter();
        let cmd = args.next().ok_or_else(|| error("empty argv"))?;
        let program = if cfg!(windows) && !shim && Path::new(&cmd).extension().is_none() {
            which::which(format!("{cmd}.exe")).or_else(|_| which::which(format!("{cmd}.com")))
        } else {
            which::which(&cmd)
        }
        .map_err(error)?;
        if shim {
            if !cfg!(windows)
                || !program
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
            {
                return Err(error("Windows batch wrapper required"));
            }
        } else if cfg!(windows)
            && !program
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"))
        {
            return Err(error("native executable required"));
        }
        let args: Vec<_> = args.collect();
        if shim
            && std::iter::once(
                program
                    .to_str()
                    .ok_or_else(|| error("invalid wrapper path"))?,
            )
            .chain(args.iter().map(String::as_str))
            .any(|s| {
                !s.chars()
                    .all(|c| c.is_alphanumeric() || " -_.:/\\=@,+".contains(c))
            })
        {
            return Err(error("unsafe wrapper argument"));
        }
        let out = runner
            .run(CommandRequest {
                program,
                args,
                shim,
                timeout: Duration::from_millis(ms),
                options,
            })
            .map_err(error)?;
        lua.to_value(&out)
    };
    t.set(
        "system",
        scope.create_function(move |lua, (argv, opts): (Vec<String>, Option<Table>)| {
            run(lua, argv, opts, false)
        })?,
    )?;
    t.set(
        "system_cmd_shim",
        scope.create_function(
            move |lua, (s, args, opts): (String, Vec<String>, Option<Table>)| {
                run(lua, std::iter::once(s).chain(args).collect(), opts, true)
            },
        )?,
    )?;
    Ok(())
}
