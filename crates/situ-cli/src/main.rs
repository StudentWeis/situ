mod engine;
mod watch;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "situ",
    version,
    about = "Configuration and runtime state reconciler (development build)"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".")]
    repo: PathBuf,
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true)]
    json_events: bool,
    #[arg(long, global = true, conflicts_with = "prefer_local")]
    prefer_repo: bool,
    #[arg(long, global = true)]
    prefer_local: bool,
    #[arg(long, global = true)]
    only: Option<String>,
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[arg(long,global=true,action=clap::ArgAction::Append)]
    feature: Vec<String>,
    #[arg(long, global = true)]
    profile: Option<String>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Validate,
    Schema {
        #[arg(long)]
        lua_meta: bool,
        #[arg(value_enum, default_value = "unit")]
        manifest: ManifestKind,
    },
    Skill,
    Trust {
        #[arg(long)]
        repo_path: bool,
    },
    Plugin {
        #[command(subcommand)]
        operation: PluginOp,
    },
    Health {
        units: Vec<String>,
    },
    /// List declared units without probing targets or loading plugins.
    Describe {
        #[arg(long)]
        features: bool,
        #[arg(long, conflicts_with = "features")]
        sandbox_paths: bool,
    },
    Feature {
        #[command(subcommand)]
        operation: FeatureOp,
    },
    Plan {
        units: Vec<String>,
    },
    Status {
        units: Vec<String>,
    },
    Watch {
        #[arg(required = true)]
        units: Vec<String>,
        #[arg(long,default_value_t=500,value_parser=clap::value_parser!(u64).range(50..=60000))]
        interval_ms: u64,
        #[arg(long)]
        once: bool,
    },
    PullDiff {
        units: Vec<String>,
        #[arg(long)]
        only_drift: bool,
    },
    Pull {
        units: Vec<String>,
        #[arg(long)]
        only_drift: bool,
        #[arg(long)]
        expect_plan: Option<String>,
    },
    /// Reconcile both directions under one directory write lock.
    Sync {
        units: Vec<String>,
    },
    /// Preview or import a single unit's compatible doter baselines.
    MigrateDoter {
        unit: String,
        #[arg(long)]
        preview: bool,
        #[arg(long)]
        from: Option<PathBuf>,
    },
    Adopt {
        #[arg(required = true)]
        units: Vec<String>,
        #[arg(long, conflicts_with = "from_local")]
        from_repo: bool,
        #[arg(long)]
        from_local: bool,
    },
    AbandonOrphan {
        atom: String,
        #[arg(long)]
        expect_receipt: String,
    },
    Confirm {
        atom: String,
        #[arg(long)]
        outcome: String,
        #[arg(long)]
        expect_intent: String,
    },
    SwitchWriter {
        #[arg(long)]
        from: PathBuf,
    },
    Apply {
        units: Vec<String>,
        #[arg(long)]
        expect_plan: Option<String>,
    },
}
#[derive(Subcommand)]
enum PluginOp {
    Sync,
    Update,
    Clean,
}
#[derive(Subcommand)]
enum FeatureOp {
    Enable {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Disable {
        #[arg(required = true)]
        names: Vec<String>,
    },
}
#[derive(clap::ValueEnum, Clone, Copy)]
enum ManifestKind {
    Root,
    Unit,
    Protocol,
}
#[derive(Deserialize)]
struct Root {
    repo_id: String,
    units: BTreeMap<String, PathBuf>,
}

#[derive(Debug)]
struct Diagnostic(&'static str, PathBuf, u8);
fn manifest<T: serde::de::DeserializeOwned>(repo: &Path, path: &Path) -> Result<T, Diagnostic> {
    let err = |code, status| Diagnostic(code, path.to_owned(), status);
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
    let repo = repo
        .canonicalize()
        .map_err(|_| Diagnostic("E_REPO_IO", repo.to_owned(), 1))?;
    let path = repo.join("situ.toml");
    let root: Root = manifest(&repo, &path)?;
    if root.repo_id.is_empty() {
        return Err(Diagnostic("E_REPO_ID", path, 3));
    }
    let mut units = Vec::new();
    let mut sandbox_units = Vec::new();
    for (name, dir) in root.units {
        let path = repo.join(&dir).join("unit.toml");
        let unit: UnitManifest = manifest(&repo, &path)?;
        if unit.unit.name != name {
            return Err(Diagnostic("E_UNIT_NAME", path, 3));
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
            && !matches!(cli.command, Command::Pull { .. } | Command::PullDiff { .. }))
    {
        eprintln!("preference applies only to the corresponding plan/write commands");
        return ExitCode::from(1);
    }
    if cli.json_events && !matches!(cli.command, Command::Watch { .. }) {
        event("preflight", json!({}));
    }
    if matches!(cli.command, Command::Skill) {
        println!(
            "situ agent guide\n\nvalidate, describe, schema, and skill are static queries. Authorize live probes and writes separately.\nPreview changes with plan --json, then apply them with apply --expect-plan <digest>.\nBefore pulling bidirectional fields, run pull-diff --only-drift. Use the same scope and digest for pull. watch only reports differences.\nExit code 1 can mean that some changes were applied. Inspect the current state before retrying. Exit code 2 means status found pending work; 3 means preflight blocked the operation. Do not resolve drift, relax isolation, or clear the ledger without authorization."
        );
        return ExitCode::SUCCESS;
    }
    if let Command::Watch {
        ref units,
        interval_ms,
        once,
    } = cli.command
    {
        return watch::run(&cli, units, cli.json_events, interval_ms, once);
    }
    if matches!(cli.command, Command::Schema { lua_meta: true, .. }) {
        print!("{}", situ_lua::LUA_META);
        return ExitCode::SUCCESS;
    }
    let result = match cli.command {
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
        Err(Diagnostic(code, file, status)) => (json!({"code":code,"file":file}), status),
    };
    let output = if matches!(cli.command, Command::Schema { .. }) {
        output
    } else {
        engine::report(&cli, output, status)
    };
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
    } else {
        println!("{output:#}");
    }
    ExitCode::from(status)
}
