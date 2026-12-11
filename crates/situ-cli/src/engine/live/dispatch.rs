use super::*;
use std::process::Command as Process;
use std::time::Duration;
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Grant {
    repo_path: bool,
    actions: BTreeSet<String>,
}
type Grants = BTreeMap<PathBuf, Grant>;
fn grants(e: &Env) -> R<Grants> {
    let p = e.state.join("trusted.json");
    match metadata(&p)? {
        None => Ok(Grants::new()),
        Some(m) if m.is_file() && disk(situ_pal::is_private(&p), &p)? => {
            serde_json::from_slice(&disk(fs::read(&p), &p)?).map_err(|_| err("E_TRUST_FILE", &p))
        }
        _ => Err(err("E_UNSAFE_PATH", &p)),
    }
}
fn builtin(id: &str) -> bool {
    matches!(
        id,
        "exec" | "macos-defaults" | "dconf" | "win-reg" | "systemd-user" | "win-task" | "launchd"
    )
}
fn file_hash(p: &Path) -> R<String> {
    let m = metadata(p)?.ok_or_else(|| err("E_PLUGIN_MISSING", p))?;
    if m.is_dir() {
        situ_pack::tree_digest(p).map_err(|_| err("E_TRUST_PATH", p))
    } else if m.is_file() {
        Ok(digest(&disk(fs::read(p), p)?))
    } else {
        Err(err("E_TRUST_PATH", p))
    }
}
fn deps(e: &Env, j: &Job, paths: &[PathBuf]) -> R<BTreeMap<PathBuf, String>> {
    paths
        .iter()
        .map(|raw| {
            let raw = raw.to_str().ok_or_else(|| err("E_PATH_ENCODING", raw))?;
            let p = e.repo.join(e.expand(raw, &j.dir, 0)?);
            let p = disk(p.canonicalize(), &p)?;
            Ok((p.clone(), file_hash(&p)?))
        })
        .collect()
}
fn resolve_program(raw: &str, dir: &Path) -> R<PathBuf> {
    let p = Path::new(raw);
    if p.is_absolute() || p.components().count() > 1 {
        return disk(dir.join(p).canonicalize(), p);
    }
    std::env::var_os("PATH")
        .and_then(|s| {
            std::env::split_paths(&s)
                .filter(|p| p.is_absolute())
                .flat_map(|p| {
                    let f = p.join(raw);
                    #[cfg(windows)]
                    {
                        vec![f.with_extension("exe"), f]
                    }
                    #[cfg(not(windows))]
                    {
                        vec![f]
                    }
                })
                .find(|f| f.is_file())
        })
        .and_then(|p| p.canonicalize().ok())
        .ok_or_else(|| err("E_EXEC_MISSING", p))
}
enum Route {
    Native(BTreeMap<String, PathBuf>),
    Lua {
        local: Option<String>,
        lock: situ_pack::Lockfile,
    },
    External {
        program: PathBuf,
        timeout: u64,
    },
}
fn identity(e: &Env, r: &Root, j: &Job, path_trust: bool) -> R<(Route, String)> {
    let id = &j.plugin;
    let mut dep = deps(e, j, &j.dependencies)?;
    let ext = r.live.external_plugins.get(id);
    if builtin(id) {
        if ext.is_some() {
            return Err(err("E_PLUGIN_SHADOW", &j.dir));
        }
        let mut programs = BTreeMap::new();
        if id == "exec" {
            for field in ["apply", "precheck", "check", "cleanup"] {
                if let Some(argv) = j.params.get(field) {
                    let argv = argv.as_array().ok_or_else(|| err("E_EXEC_ARGV", &j.dir))?;
                    let exe = resolve_program(
                        argv.first()
                            .and_then(Value::as_str)
                            .ok_or_else(|| err("E_EXEC_ARGV", &j.dir))?,
                        &j.dir,
                    )?;
                    dep.insert(exe.clone(), file_hash(&exe)?);
                    programs.insert(field.to_string(), exe.clone());
                    if !path_trust {
                        for arg in argv.iter().skip(1).filter_map(Value::as_str) {
                            let p = j.dir.join(arg);
                            if let Ok(p) = p.canonicalize()
                                && p.starts_with(&e.repo)
                                && !dep.keys().any(|k| p.starts_with(k))
                            {
                                return Err(err("E_TRUST_PATH_REQUIRED", &p));
                            }
                        }
                        let interpreter = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                        if [
                            "bash",
                            "sh",
                            "zsh",
                            "fish",
                            "dash",
                            "python",
                            "python3",
                            "node",
                            "ruby",
                            "perl",
                            "pwsh",
                            "powershell",
                            "cmd",
                        ]
                        .iter()
                        .any(|s| interpreter == *s || interpreter.starts_with("python3."))
                            && j.dependencies.is_empty()
                        {
                            return Err(err("E_TRUST_PATH_REQUIRED", &exe));
                        }
                    }
                }
            }
        }
        return Ok((
            Route::Native(programs),
            hash(&json!([
                id,
                "builtin-v1",
                if id == "exec" {
                    &j.declaration
                } else {
                    &Value::Null
                },
                if id == "exec" {
                    &j.params
                } else {
                    &Value::Null
                },
                dep
            ])),
        ));
    }
    if let Some(x) = ext {
        let p = e.repo.join(&x.executable);
        let p = disk(p.canonicalize(), &p)?;
        if !p.is_file() || !(1..=300000).contains(&x.timeout_ms) {
            return Err(err("E_EXTERNAL_PLUGIN", &p));
        }
        dep.extend(deps(e, j, &x.trust_paths)?);
        dep.insert(p.clone(), file_hash(&p)?);
        let d = hash(&json!([id, x, p, dep]));
        return Ok((
            Route::External {
                program: p,
                timeout: x.timeout_ms,
            },
            d,
        ));
    }
    let path = e.repo.join("lua");
    let local = if metadata(&path)?.is_some() {
        Some(situ_pack::tree_digest(&path).map_err(|_| err("E_TRUST_PATH", &path))?)
    } else {
        None
    };
    let locked = e.repo.join("situ-lock.json");
    let lock = if metadata(&locked)?.is_some() {
        situ_pack::Lockfile::read(&e.repo).map_err(|_| err("E_PLUGIN_LOCK", &locked))?
    } else {
        situ_pack::Lockfile::default()
    };
    lock.validate(&r.plugins)
        .map_err(|_| err("E_PLUGIN_LOCK", &locked))?;
    let d = hash(&json!([id, local, lock, dep]));
    Ok((Route::Lua { local, lock }, d))
}
pub(super) fn grant(e: &Env, r: &Root, jobs: &[Job], path: bool) -> R<()> {
    let mut g = grants(e)?;
    let mut actions = BTreeSet::new();
    for j in jobs {
        actions.insert(identity(e, r, j, path)?.1);
    }
    g.insert(
        e.repo.clone(),
        Grant {
            repo_path: path,
            actions,
        },
    );
    let p = e.state.join("trusted.json");
    disk(
        situ_pal::publish_private(
            &p,
            &serde_json::to_vec(&g).map_err(|_| err("E_TRUST_FILE", &p))?,
            metadata(&p)?.is_some(),
        ),
        &p,
    )
}
pub(super) struct Host<'a> {
    pub e: &'a Env,
    r: &'a Root,
    route: Route,
    pub action: String,
    pub auth: String,
    pub warnings: std::cell::RefCell<Vec<Value>>,
    lua_rt: std::cell::RefCell<Option<situ_lua::RuntimePath>>,
}
impl<'a> Host<'a> {
    pub fn new(e: &'a Env, r: &'a Root, j: &Job) -> R<Self> {
        let all = grants(e)?;
        let g = all.get(&e.repo);
        let path = g.is_some_and(|g| g.repo_path);
        let (route, action) = identity(e, r, j, path)?;
        if (!builtin(&j.plugin) || j.plugin == "exec")
            && !path
            && !g.is_some_and(|g| g.actions.contains(&action))
        {
            return Err(err("E_UNTRUSTED_REPO", &j.dir));
        }
        let auth = hash(&json!([
            e.repo,
            r.repo_id,
            path,
            if path { "repo_path" } else { &action },
            e.isolated,
            "unprivileged"
        ]));
        Ok(Self {
            e,
            r,
            route,
            action,
            auth,
            warnings: Default::default(),
            lua_rt: std::cell::RefCell::new(None),
        })
    }
    pub fn health(&self, j: &Job) -> R<Value> {
        match &self.route {
            Route::Native(_) => {
                Ok(json!({"status":"not_checked","description":self.call(j,"describe",json!({}))?}))
            }
            Route::External { .. } if self.call(j, "describe", json!({}))?["health"] != true => {
                Ok(json!({"status":"no_health_check"}))
            }
            _ => self.call(j, "health", json!({})),
        }
    }
    pub fn check(&self, j: &Job) -> R<()> {
        if j.action_digest != self.action || j.auth_digest != self.auth {
            return Err(err("E_PLAN_CHANGED", &j.dir));
        }
        Ok(())
    }
    pub fn save(&self, l: &Ledger) -> R<()> {
        super::save(self.e, &self.r.repo_id, l)
    }
    pub fn call(&self, j: &Job, method: &str, req: Value) -> R<Value> {
        self.collect(j, self.dispatch(j, method, req, None)?)
    }
    pub fn call_write(
        &self,
        j: &Job,
        method: &str,
        req: Value,
        cb: &mut dyn FnMut(Value) -> R<()>,
    ) -> R<Value> {
        self.collect(j, self.dispatch(j, method, req, Some(cb))?)
    }
    fn collect(&self, j: &Job, reply: Value) -> R<Value> {
        if let Some(v) = reply.get("warnings") {
            let warnings: Vec<situ_protocol::Warning> =
                serde_json::from_value(v.clone()).map_err(|_| err("E_PLUGIN_PROTOCOL", &j.dir))?;
            for w in warnings {
                self.warnings
                    .borrow_mut()
                    .push(json!({"id":j.id,"code":w.code,"message":w.message,"origin":w.origin}));
            }
        }
        Ok(reply)
    }
    fn dispatch(
        &self,
        j: &Job,
        method: &str,
        mut req: Value,
        mut cb: Option<&mut dyn FnMut(Value) -> R<()>>,
    ) -> R<Value> {
        if matches!(method, "apply" | "apply_batch" | "cleanup") {
            let fresh = Self::new(self.e, self.r, j)?;
            fresh.check(j)?;
        }
        for (k, v) in [
            ("params", j.params.clone()),
            ("home", json!(self.e.home)),
            ("isolated_home", json!(self.e.isolated)),
            ("repo", json!(self.e.repo)),
            ("repo_id", json!(self.r.repo_id)),
            ("unit_dir", json!(j.dir)),
            ("claims", json!(j.claims)),
        ] {
            req[k] = v;
        }
        if let Task::Store { key, .. } = &j.task {
            req["key"] = json!(key);
        }
        match &self.route {
            Route::Native(programs) => {
                for (k, path) in programs {
                    req["params"][k][0] = json!(path);
                }
                #[cfg(test)]
                if matches!(j.plugin.as_str(), "launchd" | "systemd-user" | "win-task")
                    && method != "describe"
                {
                    return super::service_tests::transport(j, method, &req);
                }
                situ_plugins::call(&j.plugin, method, &req).map_err(|x| plugin_error(&x, &j.dir))
            }
            Route::External { program, timeout } => {
                if self.e.isolated {
                    return Err(err("E_ISOLATED_EXEC", program));
                }
                let mut command = Process::new(program);
                command.current_dir(&j.dir);
                let mut line = serde_json::to_vec(&json!({"method":method,"request":req}))
                    .map_err(|_| err("E_PLUGIN_PROTOCOL", program))?;
                line.push(b'\n');
                let o =
                    situ_pal::process::run_input(command, Duration::from_millis(*timeout), &line)
                        .map_err(|_| err("E_PLUGIN_PROCESS", program))?;
                let non_empty: Vec<&[u8]> = o
                    .stdout
                    .split(|b| *b == b'\n')
                    .filter(|s| !s.is_empty())
                    .collect();
                if !o.status.success() {
                    if let Some(callback) = cb.as_mut() {
                        for raw in &non_empty {
                            if let Ok(v) = serde_json::from_slice::<Value>(raw)
                                && let Some(cp) = v.get("checkpoint")
                            {
                                let _ = callback(cp.clone());
                            }
                        }
                    }
                    return Err(err("E_PLUGIN_PROCESS", program));
                }
                let Some((last, prior)) = non_empty.split_last() else {
                    return Err(err("E_PLUGIN_PROTOCOL", program));
                };
                for raw in prior {
                    let v: Value = serde_json::from_slice(raw)
                        .map_err(|_| err("E_PLUGIN_PROTOCOL", program))?;
                    let Some(cp) = v.get("checkpoint") else {
                        return Err(err("E_PLUGIN_PROTOCOL", program));
                    };
                    if let Some(callback) = cb.as_mut() {
                        callback(cp.clone())?;
                    } else {
                        return Err(err("E_PLUGIN_PROTOCOL", program));
                    }
                }
                serde_json::from_slice(last).map_err(|_| err("E_PLUGIN_PROTOCOL", program))
            }
            Route::Lua { local, lock } => {
                let mut cached = self.lua_rt.borrow_mut();
                if cached.is_none() || matches!(method, "apply" | "apply_batch" | "cleanup") {
                    let data = PathBuf::from(self.e.expand("${data_dir}", &j.dir, 0)?);
                    let cache = situ_pack::Cache::new(&data);
                    let rt = situ_lua::RuntimePath::load(
                        &self.e.repo,
                        local.as_deref(),
                        &cache,
                        lock,
                        &lock.plugins.iter().map(|l| l.tree_hash.clone()).collect(),
                    )
                    .map_err(|_| err("E_PLUGIN_LOAD", &j.dir))?;
                    *cached = Some(rt);
                }
                let rt = cached.as_ref().unwrap();
                use situ_lua::Method as M;
                let method = match method {
                    "health" => M::Health,
                    "describe" => M::Describe,
                    "apply" => M::Apply,
                    "inspect" => M::Inspect,
                    "read_batch" => M::ReadBatch,
                    "discover" => M::Discover,
                    "apply_batch" => M::ApplyBatch,
                    "cleanup" => M::Cleanup,
                    "watch_targets" => M::WatchTargets,
                    _ => return Err(err("E_PLUGIN_METHOD", &j.dir)),
                };
                let roots = self.e.isolated.then(|| vec![self.e.home.clone()]);
                let claims = j
                    .claims
                    .iter()
                    .filter_map(|c| lua_claim(c, roots.as_deref()))
                    .collect::<R<Vec<_>>>()?;
                let ctx = situ_lua::Context {
                    isolated_roots: roots,
                    claims,
                    runner: Some(&situ_lua::NativeRunner),
                    ..Default::default()
                };
                let mut callback = cb;
                let mut persist = |v| {
                    callback
                        .as_mut()
                        .ok_or_else(|| anyhow::anyhow!("checkpoint unavailable"))?(
                        v
                    )
                    .map_err(|_| anyhow::anyhow!("checkpoint failed"))
                };
                let checkpoint = matches!(method, M::Apply)
                    .then_some(&mut persist as &mut dyn FnMut(Value) -> anyhow::Result<()>);
                rt.call(&j.plugin, method, &req, &ctx, checkpoint)
                    .map_err(|x| plugin_error(&x, &j.dir))
            }
        }
    }
}
fn lua_claim(c: &Claim, roots: Option<&[PathBuf]>) -> Option<R<situ_lua::Claim>> {
    let kind = match c {
        Claim::File(_) => situ_lua::ClaimKind::File,
        Claim::Tree(_) => situ_lua::ClaimKind::Tree,
        _ => return None,
    };
    let path = c.path()?;
    Some(situ_lua::Claim::resolve(kind, path, roots).map_err(|_| err("E_PLUGIN_CLAIMS", path)))
}
fn has_error_code(haystack: &str, code: &str) -> bool {
    haystack.match_indices(code).any(|(start, _)| {
        let before_ok = start == 0
            || !haystack[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after = &haystack[start + code.len()..];
        let after_ok = after
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        before_ok && after_ok
    })
}
fn plugin_error(x: &anyhow::Error, dir: &Path) -> Diagnostic {
    let code = x.to_string();
    for k in [
        "E_ISOLATED_EXEC",
        "E_ISOLATED_HOST_IPC",
        "E_ISOLATED_WRITE_ESCAPE",
        "E_PLUGIN_MISSING",
        "E_PLUGIN_UNKNOWN",
        "E_PLUGIN_PLATFORM",
        "E_PLUGIN_METHOD",
        "E_PLUGIN_PARAMS",
        "E_PLUGIN_CONTEXT",
        "E_STORE_PATH",
        "E_STORE_DOMAIN",
        "E_STORE_KEY",
        "E_STORE_TYPE",
        "E_STORE_COPY_PERMISSIONS",
        "E_STORE_COPY",
        "E_STORE_READ",
        "E_STORE_VERIFY",
        "E_DEFAULTS_ACCESS",
        "E_DCONF_ACCESS",
        "E_EXEC_ARGV",
        "E_EXEC_NATIVE_REQUIRED",
        "E_EXEC_BATCH_REQUIRED",
        "E_EXEC_BATCH_ARG",
        "E_EXEC_BATCH_PLATFORM",
        "E_PROCESS_TIMEOUT_RANGE",
        "E_EFFECT_FAILED",
        "E_SERVICE_ID",
        "E_SERVICE_ANCHOR",
        "E_SERVICE_PROBE",
        "E_SERVICE_BUSY",
        "E_SERVICE_DISPATCH",
        "E_TASK_XML",
        "E_OWNER_CONFLICT",
        "E_TARGET_HARDLINK",
        "E_TARGET_LOCKED",
        "E_SHARED_LOCK_REQUIRED",
        "E_SHARED_LOCK_BUSY",
        "E_SHARED_LOCK_CHANGED",
    ] {
        if has_error_code(&code, k) {
            return err(k, dir);
        }
    }
    err("E_PLUGIN_CALL", dir)
}
