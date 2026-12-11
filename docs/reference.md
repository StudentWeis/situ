# Configuration and CLI Reference

This document describes the `situ` manifest format, variable expansion, conditional evaluation, output modes, and common CLI workflows.

## Repository discovery and output modes

When `--repo` is omitted, `situ` resolves the repository in this order:

1. The `SITU_REPO` environment variable, if set and non-empty.
2. The current working directory or the nearest ancestor directory containing `situ.toml`.
3. The current working directory (used by `situ init` when bootstrapping a new repository).

Output formatting defaults to human-readable text when stdout is a terminal and JSON when stdout is piped. Override with `--human`, `--json`, or `--json-events` (newline-delimited JSON events).

Run `situ completions <bash|zsh|fish|powershell>` to generate shell completion scripts.

## Repository manifest (`situ.toml`)

```toml
repo_id = "dotfiles"

[defaults]
direction = "one_way" # or "two_way" (applies to files, blocks, patches, and stores; not links)
on_remove = "abandon" # or "prune"
backup = true

[features]
default = ["base"]
optional = ["work", "personal"]

[vars]
editor = "nvim"

[profiles.work]
features = ["work"]

[profiles.work.vars]
git_email = "me@work.example"

[units]
shell = "units/shell"
git = "units/git"
```

- `repo_id` identifies this repository in the user's ledger.
- `[features]` declares `default` (enabled unless disabled) and `optional` feature names.
- `[profiles.<name>]` bundles feature flags and variable overrides. Activate a profile persistently on a machine with `situ profile set <name>`, inspect it with `situ profile show`, and clear it with `situ profile clear`. Passing `--profile`, `--enable`, or `--disable` on a single command overrides features temporarily for that invocation without pruning resources owned by disabled features.
- `[plugins.<name>]` pins Lua plugin packages; `[external_plugins.<name>]` registers trusted stdio executables (enabled explicitly with `--allow-external-plugins`).

## Unit manifest (`unit.toml`)

Each unit directory contains a `unit.toml` with a `[unit]` header and optional `[[resources]]`, `[[stores]]`, and `[[effects]]` tables.

### File and link resources (`[[resources]]`)

Supported `type` values:

- `file`: Manages a regular file from `source`, inline `content`, or a `template` file, or copies a directory tree using `source_glob` + `target_dir`. Supports `direction` (`one_way` or `two_way`), `on_remove` (`abandon` or `prune`), `private`, `sensitive`, and `backup`.
- `link`: Manages a symbolic link from `source` to `target`, or a tree of links with `source_glob` + `target_dir`. Set `windows_junction = true` on Windows for directory junctions.
- `block`: Manages a delimited text block inside a shared file using `marker` and optional comment `prefix` (default `#`). Supports `source`, `content`, `template`, `direction`, `private`, `sensitive`, and `backup`.
- `patch`: Performs format-preserving key/field edits on `json`, `jsonc`, `toml`, or `ini` files via `set`, `unset_paths`, `null_paths`, and `lists` (`replace`, `union`, or `merge_by` with `match_key` and optional `order = "preserve" | "declared_first"`). Supports `if_missing = "create" | "skip"`, `lock_strategy = { file = "...", create = false | true }`, `direction`, `private`, `sensitive`, and `backup`. In `ini` patches, top-level keys use `[key]` and sectioned keys use `[section, key]`.

### Native stores (`[[stores]]`)

Built-in user preference stores batch reads and writes per store location:

- `macos-defaults`: Uses `params.domain` (including `NSGlobalDomain` / `.GlobalPreferences`) and typed values (`bool`, `int`, `float`, `string`, `data`, `date`, `array`, `object`).
- `dconf`: Uses `params.path` (trailing `/`) and canonical `gvariant` values (`{ type = "gvariant", value = { signature = "...", text = "..." } }`).
- `win-reg`: Uses `params.path` under `HKCU\...` and typed values (`string`, `reg_expand_sz`, `reg_multi_sz`, `reg_dword`, `reg_qword`, `reg_binary`). An empty value name `""` targets the key's `(Default)` value.

Native TOML scalars, arrays, and plain objects in `[stores.values]` are automatically normalized to matching typed values (`bool`, `int`, `float`, `string`, `array`, `object`); use explicit `{ type = "...", value = ... }` tables for store-specific types such as `data`, `date`, `gvariant`, or `reg_*`. Custom store plugins that implement `discover` (`capabilities.discover = true`) can opt into pulling newly observed local keys into `[stores.values]` by setting `pull_new_keys = "discover"` (abandoned keys retain a tombstone while present locally so they are not re-added automatically). Set `sensitive = true` on a store or resource to redact its hashes and values from plans, diffs, and diagnostics.

### User services and effectors (`[[effects]]`)

- `launchd`: Manages user agents under `~/Library/LaunchAgents`. The plist must either reference a program file inside the repository or declare `X-Situ-Origin` (or `EnvironmentVariables.SITU_ORIGIN`) matching the unit effect origin. Set `params.ensure_running = true` for `KeepAlive` agents to verify `state = running` and wait briefly for convergence after `bootstrap`; parent directories for `StandardOutPath` / `StandardErrorPath` inside `${home}` are created on apply.
- `systemd-user`: Manages `.service`, `.timer`, `.socket`, and `.path` units under `$XDG_CONFIG_HOME/systemd/user` (or `~/.config/systemd/user`) with `X-Situ-Origin` in `[Unit]`. Set `params.enabled = true | false` to manage `systemctl --user enable` / `disable`.
- `win-task`: Manages current-user Windows scheduled tasks.
- `exec`: Runs declared argv commands directly without a shell. Supports `params.check`, `params.apply`, optional `params.cleanup`, `params.env`, `params.cwd`, `params.pending_exit_codes`, and `params.synchronous`.
- Lua plugins (`lua/<pkg>/init.lua` or `[plugins.<name>]`) receive `situ.fs.with_lock(path, { create = true }, fn)` during write phases for claim-checked cooperative file locking.

## Variables and escaping

Templates and path/parameter strings expand `${name}` placeholders:

- Built-in variables: `home`, `config_dir`, `data_dir`, `state_dir`, `cache_dir`, `os`, `arch`, `repo`, and `unit_dir`.
- Custom variables come from `[vars]` in `situ.toml` and the active profile's `[profiles.<name>.vars]`.
- Write `$${VAR}` to emit a literal `${VAR}` (useful for shell scripts). Standard shell `$$` is preserved verbatim.

## Conditions (`when`)

Resources, stores, and effects accept a `when` table:

```toml
when = { os = ["unix"], arch = ["aarch64", "x86_64"], features = ["work"], not_feature = "minimal" }
```

- `os`: Accepts `"macos"`, `"linux"`, `"windows"`, and the shorthand `"unix"` (matches `"macos"` and `"linux"`).
- `arch`: Matches `std::env::consts::ARCH` (for example `"aarch64"`, `"x86_64"`).
- `feature` / `features`: Requires all listed features to be active.
- `not_feature`: Requires the listed feature to be inactive.

## Common commands and exit codes

| Command | Purpose |
| --- | --- |
| `situ init` | Create a starter `situ.toml` and example unit in an empty directory. |
| `situ validate` | Statically validate manifests, `when` conditions, sources, and schemas without executing plugins or creating state. |
| `situ plan [--diff]` | Preview pending changes and print `plan_digest`. `--diff` includes unified text diffs and structured store diffs (redacting `sensitive` and `private` targets). |
| `situ apply [--expect-plan <digest>]` | Apply changes atomically; refuses to overwrite local drift unless explicitly resolved with `--prefer-repo`. |
| `situ pull-diff --only-drift [--diff]` | Preview bidirectional local edits before pulling them back into the repository. |
| `situ pull --only-drift [--expect-plan <digest>]` | Pull previewed local changes into repository sources or `unit.toml`. |
| `situ sync --plan [--diff]` | Preview a two-way reconciliation (pull then apply) and print its combined `plan_digest`. |
| `situ sync [--expect-plan <digest>]` | Reconcile both directions under one state lock, refusing stale plans when `--expect-plan` is given. |
| `situ profile set\|clear\|show` | Persist or inspect the machine's active profile in the ledger. |
| `situ watch [--interval-ms <ms>] [--prefer-local] [--pull-drift]` | Poll managed targets and report drift; `--pull-drift` automatically pulls stabilized baselined local-only drift (incompatible with `--prefer-local`). |
| `situ confirm <id> --outcome <settled\|not_committed> --expect-intent <digest>` | Resolve an interrupted runtime dispatch or cleanup intent after manually verifying host state. |
| `situ plugin clean [--prune-missing]` | Remove unused cached plugin packages (`--prune-missing` drops ledger registrations for deleted repositories). |

Exit codes:

- `0`: Success (or `status` converged).
- `1`: Runtime or I/O error (partial changes may have occurred during `apply`; inspect state before retrying).
- `2`: `status` found pending work or drift.
- `3`: Preflight blocked (drift, conflict, stale `plan_digest`, validation error, or unconfirmed unknown intent).
