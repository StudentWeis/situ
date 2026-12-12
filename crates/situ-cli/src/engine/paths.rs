use super::{Env, R, disk, err, metadata};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub(super) enum Target {
    Single(String),
    Candidates(Choices),
    Platform(BTreeMap<String, Target>),
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Choices {
    first_existing: Vec<String>,
}
impl Target {
    pub(super) fn validate_static(&self, p: &Path) -> R<()> {
        match self {
            Self::Single(s) => {
                if s.is_empty() {
                    return Err(err("E_TARGET", p));
                }
                Ok(())
            }
            Self::Candidates(c) => {
                if c.first_existing.is_empty() || c.first_existing.iter().any(String::is_empty) {
                    return Err(err("E_TARGET", p));
                }
                Ok(())
            }
            Self::Platform(map) => {
                if map.is_empty()
                    || map
                        .keys()
                        .any(|k| !matches!(k.as_str(), "macos" | "linux" | "windows" | "unix"))
                {
                    return Err(err("E_PLATFORM", p));
                }
                for child in map.values() {
                    child.validate_static(p)?;
                }
                Ok(())
            }
        }
    }
    pub(super) fn static_literal(&self) -> Option<&str> {
        match self {
            Self::Single(s) if !s.contains("${") && !s.starts_with("~/") => Some(s.as_str()),
            _ => None,
        }
    }
    pub(super) fn resolve(
        &self,
        e: &Env,
        unit: &Path,
        owned: impl Fn(&Path) -> bool + Copy,
    ) -> R<PathBuf> {
        match self {
            Self::Single(s) => e.path(s, unit),
            Self::Platform(map) => {
                if map
                    .keys()
                    .any(|k| !matches!(k.as_str(), "macos" | "linux" | "windows" | "unix"))
                {
                    return Err(err("E_PLATFORM", unit));
                }
                map.get(std::env::consts::OS)
                    .or_else(|| if cfg!(unix) { map.get("unix") } else { None })
                    .ok_or_else(|| err("E_PLATFORM", unit))?
                    .resolve(e, unit, owned)
            }
            Self::Candidates(c) => {
                let mut bound = Vec::new();
                let mut first = None;
                let mut selected = None;
                for candidate in &c.first_existing {
                    let p = e.path(candidate, unit)?;
                    if first.is_none() {
                        first = Some(p.clone())
                    }
                    if owned(&p) {
                        bound.push(p.clone())
                    }
                    if selected.is_none() && metadata(&p)?.is_some() {
                        selected = Some(p)
                    }
                }
                let p = selected.or(first).ok_or_else(|| err("E_TARGET", unit))?;
                if bound.iter().any(|old| old != &p) {
                    return Err(err("E_TARGET_SHADOWED", &p));
                }
                Ok(p)
            }
        }
    }
}

pub(super) fn expand_resource(
    r: &super::Resource,
    e: &Env,
    unit: &Path,
    owned: impl Fn(&Path) -> bool + Copy,
) -> R<Vec<(PathBuf, PathBuf)>> {
    if [&r.source, &r.source_glob, &r.content, &r.template]
        .iter()
        .filter(|s| s.is_some())
        .count()
        != 1
    {
        return Err(err("E_RESOURCE_SOURCE", unit));
    }
    if r.content.is_some() {
        if r.kind != super::Kind::File || r.target_dir.is_some() {
            return Err(err("E_RESOURCE_SOURCE", unit));
        }
        return Ok(vec![(
            unit.join("unit.toml"),
            r.target
                .as_ref()
                .ok_or_else(|| err("E_TARGET", unit))?
                .resolve(e, unit, owned)?,
        )]);
    }
    if r.template.is_some() && r.kind != super::Kind::File {
        return Err(err("E_RESOURCE_SOURCE", unit));
    }
    match (
        r.source.as_ref().or(r.template.as_ref()),
        &r.source_glob,
        &r.target,
        &r.target_dir,
    ) {
        (Some(src), None, Some(t), None) => {
            let raw = unit.join(e.expand(src, unit, 0)?);
            let source = disk(raw.canonicalize(), &raw)?;
            if !source.starts_with(&e.repo) {
                return Err(err("E_SOURCE_ESCAPE", &source));
            }
            Ok(vec![(source, t.resolve(e, unit, owned)?)])
        }
        (None, Some(pattern), Some(t), None) | (None, Some(pattern), None, Some(t)) => {
            let target = t.resolve(e, unit, owned)?;
            if metadata(&target)?.is_some_and(|m| !m.is_dir()) {
                return Err(err("E_ISOLATED_WRITE_ESCAPE", &target));
            }
            let pattern = unit.join(e.expand(pattern, unit, 0)?);
            let prefix: PathBuf = pattern
                .components()
                .take_while(|c| !c.as_os_str().to_string_lossy().contains(['*', '?', '[']))
                .collect();
            let tail = pattern
                .strip_prefix(&prefix)
                .map_err(|_| err("E_GLOB", unit))?;
            if tail.as_os_str().is_empty() {
                return Err(err("E_GLOB", unit));
            }
            let base = disk(prefix.canonicalize(), &prefix)?;
            if !base.starts_with(&e.repo) {
                return Err(err("E_SOURCE_ESCAPE", &base));
            }
            if !base.is_dir() {
                return Err(err("E_SOURCE_TYPE", &base));
            }
            let tail_str = tail.to_str().ok_or_else(|| err("E_PATH_ENCODING", unit))?;
            let glob = glob::Pattern::new(tail_str).map_err(|_| err("E_GLOB", unit))?;
            let opt = glob::MatchOptions {
                require_literal_separator: true,
                ..Default::default()
            };
            let mut walk = walkdir::WalkDir::new(&base)
                .follow_root_links(false)
                .follow_links(false)
                .min_depth(1)
                .max_open(64)
                .sort_by_file_name();
            if !tail_str.contains("**")
                && tail.components().all(|c| matches!(c, Component::Normal(_)))
            {
                walk = walk.max_depth(tail.components().count());
            }
            let mut items = vec![];
            // The prefix is already canonicalized and checked against the repository.
            for item in walk {
                let f = item.map_err(|_| err("E_GLOB_READ", &base))?;
                if !f.file_type().is_file() {
                    continue;
                }
                let rel = f.relative_path();
                if glob.matches_path_with(rel, opt) {
                    let raw = target.join(rel);
                    let p = disk(situ_pal::entry(&raw), &raw)?;
                    if !p.starts_with(&target)
                        || [&e.repo, &e.state]
                            .iter()
                            .any(|x| p.starts_with(x) || x.starts_with(&p))
                    {
                        return Err(err("E_ISOLATED_WRITE_ESCAPE", &p));
                    }
                    items.push((f.into_path(), p));
                }
            }
            Ok(items)
        }
        _ => Err(err("E_RESOURCE_SOURCE", unit)),
    }
}

impl Env {
    pub(super) fn expand(&self, input: &str, unit: &Path, depth: u8) -> R<String> {
        situ_core::template::expand(
            input,
            depth,
            &mut |expr, next_depth| {
                if let Some(expr) = expr.strip_prefix("env:") {
                    let (name, fallback) = expr
                        .split_once(":-")
                        .map_or((expr, None), |(a, b)| (a, Some(b)));
                    if name.is_empty()
                        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return Err(err("E_VARIABLE", unit));
                    }
                    return match std::env::var(name) {
                        Ok(v) if !v.is_empty() => Ok(v),
                        Ok(_) | Err(std::env::VarError::NotPresent) => self.expand(
                            fallback.ok_or_else(|| err("E_VARIABLE", unit))?,
                            unit,
                            next_depth,
                        ),
                        Err(_) => Err(err("E_PATH_ENCODING", unit)),
                    };
                }
                if let Some(v) = self.vars.get(expr) {
                    return self.expand(v, unit, next_depth);
                }
                match expr {
                    "os" => return Ok(std::env::consts::OS.to_owned()),
                    "arch" => return Ok(std::env::consts::ARCH.to_owned()),
                    _ => {}
                }
                let (key, posix) = expr
                    .strip_suffix("_posix")
                    .map_or((expr, false), |k| (k, true));
                let xdg = |key: &str, fallback: &str| {
                    if !self.isolated
                        && let Some(s) = std::env::var_os(key)
                            .map(PathBuf::from)
                            .filter(|p| p.is_absolute())
                    {
                        return s;
                    }
                    self.home.join(fallback)
                };
                let p = match key {
                    "home" => self.home.clone(),
                    "repo" => self.repo.clone(),
                    "unit_dir" => unit.to_owned(),
                    "xdg_config" => xdg("XDG_CONFIG_HOME", ".config"),
                    "cache_dir" => {
                        if cfg!(target_os = "macos") {
                            self.home.join("Library/Caches")
                        } else if cfg!(windows) {
                            xdg("LOCALAPPDATA", "AppData/Local")
                        } else {
                            xdg("XDG_CACHE_HOME", ".cache")
                        }
                    }
                    "data_dir" => {
                        if cfg!(windows) {
                            xdg("LOCALAPPDATA", "AppData/Local")
                        } else {
                            xdg("XDG_DATA_HOME", ".local/share")
                        }
                    }
                    "state_dir" => self
                        .state
                        .parent()
                        .ok_or_else(|| err("E_STATE_DIR", unit))?
                        .to_owned(),
                    "app_config" | "app_local" if cfg!(target_os = "macos") => {
                        self.home.join("Library/Application Support")
                    }
                    "app_config" if cfg!(windows) => xdg("APPDATA", "AppData/Roaming"),
                    "app_local" if cfg!(windows) => xdg("LOCALAPPDATA", "AppData/Local"),
                    "app_config" => xdg("XDG_CONFIG_HOME", ".config"),
                    "app_local" => xdg("XDG_DATA_HOME", ".local/share"),
                    _ => return Err(err("E_VARIABLE", unit)),
                };
                let s = p.to_str().ok_or_else(|| err("E_PATH_ENCODING", unit))?;
                Ok(if posix && cfg!(windows) {
                    s.replace('\\', "/")
                } else {
                    s.into()
                })
            },
            &|| err("E_VARIABLE", unit),
        )
    }
    pub(super) fn path(&self, target: &str, unit: &Path) -> R<PathBuf> {
        let expanded = self.expand(target, unit, 0)?;
        let raw = if let Some(rel) = expanded.strip_prefix("~/") {
            self.home.join(rel)
        } else {
            PathBuf::from(expanded)
        };
        let p = disk(situ_pal::entry(&raw), &raw)?;
        if self.isolated && !p.starts_with(&self.home) || p == self.home {
            return Err(err("E_ISOLATED_WRITE_ESCAPE", &p));
        }
        if [&self.repo, &self.state]
            .iter()
            .any(|x| p.starts_with(x) || x.starts_with(&p))
        {
            return Err(err("E_OWNER_CONFLICT", &p));
        }
        Ok(p)
    }
}
