mod engine;
mod human;
mod watch;
use clap::{CommandFactory, Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal},
    path::{Path, PathBuf},
    process::ExitCode,
};

fn discover_repo() -> PathBuf {
    if let Some(env_repo) = std::env::var_os("SITU_REPO")
        && !env_repo.is_empty()
    {
        return PathBuf::from(env_repo);
    }
    if let Ok(cwd) = std::env::current_dir() {
        for dir in cwd.ancestors() {
            if dir.join("situ.toml").is_file() {
                return dir.to_path_buf();
            }
        }
    }
    PathBuf::from(".")
}

#[derive(Parser)]
#[command(
    name = "situ",
    version,
    about = "Cross-platform configuration and runtime state reconciler"
)]
struct Cli {
    /// Path to the configuration repository (defaults to $SITU_REPO, nearest ancestor with situ.toml, or '.')
    #[arg(long, global = true, default_value_os_t = discover_repo())]
    repo: PathBuf,
    /// Emit compact machine-readable JSON output
    #[arg(long, global = true, conflicts_with = "human")]
    json: bool,
    /// Emit newline-delimited JSON lifecycle events
    #[arg(long, global = true, conflicts_with = "human")]
    json_events: bool,
    /// Force concise human-readable terminal output even when stdout is piped
    #[arg(long, global = true)]
    human: bool,
    /// Resolve drift/conflicts in favor of repository declarations during plan/apply
    #[arg(long, global = true, conflicts_with = "prefer_local")]
    prefer_repo: bool,
    /// Resolve drift/conflicts in favor of live local state during pull/pull-diff/watch
    #[arg(long, global = true)]
    prefer_local: bool,
    /// Scope operations to a single target path or atom identifier
    #[arg(long, global = true)]
    only: Option<String>,
    /// Override HOME / USERPROFILE and isolate writes inside that directory
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Override the ledger and backup state directory
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Temporarily enable an optional feature for this invocation (repeatable)
    #[arg(long, global = true, action = clap::ArgAction::Append)]
    feature: Vec<String>,
    /// Temporarily evaluate a named profile for this invocation
    #[arg(long, global = true)]
    profile: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scaffold a starter situ.toml and example unit in the target directory
    Init {
        /// Repository identifier written to situ.toml (defaults to directory name)
        #[arg(long)]
        repo_id: Option<String>,
    },
    /// Statically validate manifests without probing live targets or loading plugins
    Validate,
    /// Export JSON schemas for manifests, the plugin protocol, or LuaCATS annotations
    Schema {
        /// Output LuaCATS type definitions for situ Lua plugins instead of JSON schema
        #[arg(long)]
        lua_meta: bool,
        /// Schema target to export
        #[arg(value_enum, default_value = "unit")]
        manifest: ManifestKind,
    },
    /// Print the AI agent operational guide
    Skill,
    /// Generate shell completion scripts for bash, zsh, fish, or powershell
    Completions {
        /// Target shell
        #[arg(value_enum)]
        shell: ShellKind,
    },
    /// Record content hashes (or worktree path) of plugins and exec actions as trusted
    Trust {
        /// Trust actions loaded from this repository path instead of individual content hashes
        #[arg(long)]
        repo_path: bool,
    },
    /// Manage Git-backed Lua plugin packages and the shared plugin cache
    Plugin {
        #[command(subcommand)]
        operation: PluginOp,
    },
    /// Run plugin health checks for declared units
    Health {
        /// Optional list of unit names to check (defaults to all units)
        units: Vec<String>,
    },
    /// List declared units, features, or static sandbox paths without live probes
    Describe {
        /// Show required, optional, and persistently enabled features
        #[arg(long)]
        features: bool,
        /// List static repository/target paths for sandbox policy generation
        #[arg(long, conflicts_with = "features")]
        sandbox_paths: bool,
    },
    /// Persistently enable or disable optional features in the ledger
    Feature {
        #[command(subcommand)]
        operation: FeatureOp,
    },
    /// Persistently select, clear, or inspect the active profile in the ledger
    Profile {
        #[command(subcommand)]
        operation: ProfileOp,
    },
    /// Preview reconciliation changes without writing targets or updating the ledger
    Plan {
        /// Include unified/field diffs for non-sensitive planned changes
        #[arg(long)]
        diff: bool,
        /// Optional list of unit names to plan (defaults to all units)
        units: Vec<String>,
    },
    /// Check convergence (exits 0 when converged, 2 when pending, 3 when blocked)
    Status {
        /// Optional list of unit names to inspect (defaults to all units)
        units: Vec<String>,
    },
    /// Watch units for local drift; read-only by default, or pull baselined drift with --pull-drift
    Watch {
        /// Unit names to watch
        #[arg(required = true)]
        units: Vec<String>,
        /// Polling interval in milliseconds (50..=60000)
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(50..=60000))]
        interval_ms: u64,
        /// Emit a single observation and exit
        #[arg(long)]
        once: bool,
        /// Automatically pull baselined local-only drift into the repository (never resolves conflicts or edits live targets)
        #[arg(long)]
        pull_drift: bool,
    },
    /// Preview reverse changes from live targets back to the repository
    PullDiff {
        /// Include unified/field diffs for non-sensitive pullable changes
        #[arg(long)]
        diff: bool,
        /// Restrict preview to local drift on already-baselined resources
        #[arg(long)]
        only_drift: bool,
        /// Optional list of unit names to inspect (defaults to all units)
        units: Vec<String>,
    },
    /// Write approved bidirectional target changes back into the repository
    Pull {
        /// Optional list of unit names to pull (defaults to all units)
        units: Vec<String>,
        /// Pull only local drift on already-baselined resources
        #[arg(long)]
        only_drift: bool,
        /// Abort unless the current pull plan matches this plan_digest
        #[arg(long)]
        expect_plan: Option<String>,
    },
    /// Reconcile both directions (pull then apply) under one write lock
    Sync {
        /// Preview the two-way sync plan without writing targets, manifests, or the ledger
        #[arg(long)]
        plan: bool,
        /// Include unified/field diffs when previewing with --plan
        #[arg(long, requires = "plan")]
        diff: bool,
        /// Abort unless the live sync plan matches this plan_digest
        #[arg(long, conflicts_with = "plan")]
        expect_plan: Option<String>,
        /// Optional list of unit names to synchronize (defaults to all units)
        units: Vec<String>,
    },
    /// Preview or import a single unit's compatible doter baselines
    MigrateDoter {
        /// Unit name to import baselines into
        unit: String,
        /// Preview mappings without modifying the ledger
        #[arg(long)]
        preview: bool,
        /// Explicit path to the legacy doter state.json file
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Record an explicit baseline for existing unbaselined resources
    Adopt {
        /// Unit names whose resources should be adopted
        #[arg(required = true)]
        units: Vec<String>,
        /// Record repository content as the baseline
        #[arg(long, conflicts_with = "from_local")]
        from_repo: bool,
        /// Record current local content as the baseline
        #[arg(long)]
        from_local: bool,
    },
    /// Release ledger ownership of a removed plugin atom whose plugin is no longer available
    AbandonOrphan {
        /// Full atom identifier to abandon
        atom: String,
        /// Expected receipt_digest guarding against concurrent state changes
        #[arg(long)]
        expect_receipt: String,
    },
    /// Confirm the outcome of an interrupted store, effect, or cleanup operation
    Confirm {
        /// Full atom identifier with an unresolved intent
        atom: String,
        /// Operator-verified outcome: committed, settled, or not_committed
        #[arg(long)]
        outcome: String,
        /// Expected intent_digest from plan/status output
        #[arg(long)]
        expect_intent: String,
    },
    /// Transfer single-writer ledger ownership from an old worktree path to --repo
    SwitchWriter {
        /// Previous registered writer worktree path
        #[arg(long)]
        from: PathBuf,
    },
    /// Apply planned configuration changes to targets and update the ledger
    Apply {
        /// Optional list of unit names to apply (defaults to all units)
        units: Vec<String>,
        /// Abort unless the live plan matches this plan_digest
        #[arg(long)]
        expect_plan: Option<String>,
    },
}

#[derive(Subcommand)]
enum PluginOp {
    /// Populate the cache for exact revisions pinned in situ-lock.json
    Sync,
    /// Resolve declared plugin versions and update situ-lock.json
    Update,
    /// Remove unreferenced plugin snapshots from the cache
    Clean {
        /// Drop registered repository paths that no longer exist on disk before cleaning
        #[arg(long)]
        prune_missing: bool,
    },
}

#[derive(Subcommand)]
enum FeatureOp {
    /// Persistently enable one or more optional features
    Enable {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Persistently disable one or more optional features
    Disable {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ProfileOp {
    /// Persistently activate a profile declared in situ.toml
    Set {
        /// Profile name declared under `[profiles.<name>]`
        name: String,
    },
    /// Clear the persistently active profile
    Clear,
    /// Show the active and available profiles
    Show,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum ManifestKind {
    Root,
    Unit,
    Protocol,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum ShellKind {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Deserialize)]
struct Root {
    repo_id: String,
    units: BTreeMap<String, PathBuf>,
}

#[derive(Debug)]
struct Diagnostic(&'static str, PathBuf, u8, Option<&'static str>);

fn manifest<T: serde::de::DeserializeOwned>(repo: &Path, path: &Path) -> Result<T, Diagnostic> {
    let err = |code, status| Diagnostic(code, path.to_owned(), status, None);
    let real = path.canonicalize().map_err(|_| err("E_MANIFEST_IO", 1))?;
    if !real.starts_with(repo) {
        return Err(err("E_MANIFEST_ESCAPE", 3));
    }
    if !real.is_file() {
        return Err(err("E_MANIFEST_TYPE", 3));
    }
    let content = fs::read_to_string(real).map_err(|_| err("E_MANIFEST_IO", 1))?;
    engine::parse_manifest(path, &content).map_err(|_| err("E_MANIFEST_INVALID", 3))
}

fn describe(repo: &Path, sandbox: bool) -> Result<Value, Diagnostic> {
    engine::clear_reads();
    let repo = repo
        .canonicalize()
        .map_err(|_| Diagnostic("E_REPO_IO", repo.to_owned(), 1, None))?;
    let path = repo.join("situ.toml");
    let root: Root = manifest(&repo, &path)?;
    if root.repo_id.is_empty() {
        return Err(Diagnostic("E_REPO_ID", path, 3, None));
    }
    let mut units = Vec::new();
    let mut sandbox_units = Vec::new();
    for (name, dir) in root.units {
        let path = repo.join(&dir).join("unit.toml");
        let unit: UnitManifest = manifest(&repo, &path)?;
        if unit.unit.name != name {
            return Err(Diagnostic("E_UNIT_NAME", path, 3, None));
        }
        if sandbox {
            let mut paths = vec![json!({"file":path})];
            let mut dynamic = !unit.effects.is_empty() || !unit.stores.is_empty();
            for r in &unit.resources {
                for key in ["source", "template", "target", "source_glob", "target_dir"] {
                    if let Some(v) = r.get(key) {
                        if let Some(s) = v
                            .as_str()
                            .filter(|s| !s.contains("${") && !s.contains(['*', '?', '[']))
                        {
                            paths.push(json!({"role":key,"path":if matches!(key,"source"|"template"){repo.join(&dir).join(s)}else{PathBuf::from(s)}}));
                        } else {
                            dynamic = true;
                        }
                    }
                }
            }
            sandbox_units.push(json!({"unit":name,"paths":paths,"dynamic":dynamic}));
        }
        units.push(json!({"name":name,"path":dir,"resources":unit.resources.len(),"stores":unit.stores.len(),"effects":unit.effects.len()}));
    }
    if sandbox {
        return Ok(json!({"repo_id":root.repo_id,"units":sandbox_units}));
    }
    Ok(json!({"repo_id":root.repo_id,"units":units}))
}

fn init_repo(repo: &Path, repo_id: Option<&str>) -> Result<Value, Diagnostic> {
    if !repo.exists() {
        fs::create_dir_all(repo).map_err(|_| Diagnostic("E_IO", repo.to_owned(), 1, None))?;
    }
    let root_manifest = repo.join("situ.toml");
    if root_manifest.exists() {
        return Err(Diagnostic("E_ALREADY_INITIALIZED", root_manifest, 3, None));
    }
    let raw_id = repo_id
        .map(str::to_owned)
        .or_else(|| {
            repo.canonicalize()
                .ok()
                .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_owned))
        })
        .unwrap_or_else(|| "dotfiles".to_owned());
    let sanitized: String = raw_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let id = if sanitized.is_empty() {
        "dotfiles".to_owned()
    } else {
        sanitized
    };
    let example_dir = repo.join("example");
    fs::create_dir_all(&example_dir)
        .map_err(|_| Diagnostic("E_IO", example_dir.clone(), 1, None))?;
    let root_toml = format!("repo_id = '{id}'\n\n[units]\nexample = 'example'\n");
    let unit_toml = "[unit]\nname = 'example'\n\n[[resources]]\ntype = 'file'\nsource = 'greeting.txt'\ntarget = '${xdg_config}/situ-example/greeting.txt'\n";
    let greeting = "Hello from situ\n";
    fs::write(&root_manifest, root_toml)
        .map_err(|_| Diagnostic("E_IO", root_manifest.clone(), 1, None))?;
    let unit_path = example_dir.join("unit.toml");
    fs::write(&unit_path, unit_toml).map_err(|_| Diagnostic("E_IO", unit_path.clone(), 1, None))?;
    let greeting_path = example_dir.join("greeting.txt");
    fs::write(&greeting_path, greeting)
        .map_err(|_| Diagnostic("E_IO", greeting_path.clone(), 1, None))?;
    Ok(json!({
        "initialized": true,
        "repo_id": id,
        "files": [root_manifest, unit_path, greeting_path]
    }))
}

fn generate_completions(shell: ShellKind) -> String {
    let cmd = Cli::command();
    let subcommands: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_owned())
        .collect();
    let global_flags: Vec<String> = cmd
        .get_arguments()
        .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
        .collect();
    let subs = subcommands.join(" ");
    let flags = global_flags.join(" ");
    match shell {
        ShellKind::Bash => format!(
            "_situ_completions() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  if [[ $COMP_CWORD -eq 1 ]]; then\n    COMPREPLY=( $(compgen -W \"{subs} {flags}\" -- \"$cur\") )\n  else\n    COMPREPLY=( $(compgen -W \"{flags}\" -- \"$cur\") )\n  fi\n}}\ncomplete -F _situ_completions situ\n"
        ),
        ShellKind::Zsh => {
            let mut lines =
                String::from("#compdef situ\n\n_situ() {\n  local -a commands\n  commands=(\n");
            for s in cmd.get_subcommands() {
                let about = s
                    .get_about()
                    .map(|a| a.to_string().replace('\'', "'\\''"))
                    .unwrap_or_default();
                lines.push_str(&format!("    '{}:{about}'\n", s.get_name()));
            }
            lines.push_str("  )\n  _arguments -C \\\n");
            for a in cmd.get_arguments() {
                if let Some(long) = a.get_long() {
                    let help = a
                        .get_help()
                        .map(|h| {
                            h.to_string()
                                .replace('\'', "'\\''")
                                .replace('[', "\\[")
                                .replace(']', "\\]")
                        })
                        .unwrap_or_default();
                    lines.push_str(&format!("    '--{long}[{help}]' \\\n"));
                }
            }
            lines.push_str("    '1:command:->cmd' \\\n    '*::arg:->args'\n  case $state in\n    cmd) _describe 'command' commands ;;\n  esac\n}\n_situ \"$@\"\n");
            lines
        }
        ShellKind::Fish => {
            let mut lines = String::new();
            for s in cmd.get_subcommands() {
                let about = s
                    .get_about()
                    .map(|a| a.to_string().replace('\'', "\\'"))
                    .unwrap_or_default();
                lines.push_str(&format!(
                    "complete -c situ -n '__fish_use_subcommand' -a '{}' -d '{about}'\n",
                    s.get_name()
                ));
            }
            for a in cmd.get_arguments() {
                if let Some(long) = a.get_long() {
                    let help = a
                        .get_help()
                        .map(|h| h.to_string().replace('\'', "\\'"))
                        .unwrap_or_default();
                    lines.push_str(&format!("complete -c situ -l '{long}' -d '{help}'\n"));
                }
            }
            lines
        }
        ShellKind::Powershell => format!(
            "Register-ArgumentCompleter -Native -CommandName situ -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $words = @({})\n  $words | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n  }}\n}}\n",
            subcommands
                .iter()
                .chain(&global_flags)
                .map(|w| format!("'{w}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

#[derive(Deserialize)]
struct UnitManifest {
    unit: Identity,
    #[serde(default)]
    resources: Vec<toml::Table>,
    #[serde(default)]
    effects: Vec<toml::Table>,
    #[serde(default)]
    stores: Vec<toml::Table>,
}
#[derive(Deserialize)]
struct Identity {
    name: String,
}
fn event(name: &str, data: Value) {
    println!("{}", json!({"event":name,"data":data}))
}

const SKILL_GUIDE: &str = "situ agent guide\n\nvalidate, describe, schema, and skill are static queries. Authorize live probes and writes separately.\nPreview changes with plan --json, then apply them with apply --expect-plan <digest>. Preview two-way sync with sync --plan --json, then execute with sync --expect-plan <digest>.\nBefore pulling bidirectional fields, run pull-diff --only-drift. Use the same scope and digest for pull. watch is read-only unless --pull-drift is explicitly passed (which pulls baselined local-only drift without resolving conflicts).\nExit code 1 can mean that some changes were applied. Inspect the current state before retrying. Exit code 2 means status found pending work; 3 means preflight blocked the operation. Do not resolve drift, relax isolation, or clear the ledger without authorization.";

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(v) => v,
        Err(e) => {
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    if (cli.prefer_repo && !matches!(cli.command, Command::Apply { .. } | Command::Plan { .. }))
        || (cli.prefer_local
            && !matches!(
                cli.command,
                Command::Pull { .. }
                    | Command::PullDiff { .. }
                    | Command::Watch {
                        pull_drift: false,
                        ..
                    }
            ))
    {
        eprintln!("preference applies only to the corresponding plan/write commands");
        return ExitCode::from(1);
    }
    if let Command::Completions { shell } = cli.command {
        print!("{}", generate_completions(shell));
        return ExitCode::SUCCESS;
    }
    if matches!(cli.command, Command::Schema { lua_meta: true, .. }) {
        print!("{}", situ_lua::LUA_META);
        return ExitCode::SUCCESS;
    }
    if matches!(cli.command, Command::Skill) {
        if cli.json_events {
            event("preflight", json!({}));
            event("finished", json!({"exit_code": 0}));
            event("summary", json!({"guide": SKILL_GUIDE}));
        } else if cli.json {
            println!("{}", json!({"guide": SKILL_GUIDE}));
        } else {
            println!("{SKILL_GUIDE}");
        }
        return ExitCode::SUCCESS;
    }
    if let Command::Watch {
        ref units,
        interval_ms,
        once,
        pull_drift,
    } = cli.command
    {
        return watch::run(&cli, units, cli.json_events, interval_ms, once, pull_drift);
    }
    if cli.json_events {
        event("preflight", json!({}));
    }
    let result = match cli.command {
        Command::Init { ref repo_id } => init_repo(&cli.repo, repo_id.as_deref()).map(|v| (v, 0)),
        Command::Validate => engine::validate(&cli.repo),
        Command::Schema { manifest, .. } => Ok((engine::schema(manifest), 0)),
        Command::Describe {
            features: false,
            sandbox_paths,
        } => describe(&cli.repo, sandbox_paths).map(|v| (v, 0)),
        ref command => engine::run(&cli, command),
    };
    let (output, status) = match result {
        Ok(outcome) => outcome,
        Err(Diagnostic(code, file, status, io_kind)) => {
            let mut obj = json!({"code":code,"file":file});
            if let Some(kind) = io_kind {
                obj["io_kind"] = json!(kind);
            }
            (obj, status)
        }
    };
    let output = if matches!(cli.command, Command::Schema { .. }) {
        output
    } else {
        engine::report(&cli, output, status)
    };
    let use_human = !cli.json
        && !cli.json_events
        && !matches!(cli.command, Command::Schema { .. })
        && (cli.human || io::stdout().is_terminal());
    if cli.json_events {
        for w in output
            .get("warnings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            event("warning", w.clone());
        }
        event("finished", json!({"exit_code":status}));
        event("summary", output);
    } else if cli.json {
        println!("{output}");
    } else if use_human {
        print!("{}", human::render(&output));
    } else {
        println!("{output:#}");
    }
    ExitCode::from(status)
}
