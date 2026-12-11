# Changelog

All notable changes to this project will be documented in this file.

## [0.3.2] - 2026-12-11

### Fixes

- **Vendored static `libgit2` linking**: Enable `vendored-libgit2` on `git2` in `situ-pack` so release binaries never link against a host Homebrew or system `libgit2` shared library.

## [0.3.1] - 2026-12-11

### Fixes

- **Batch custom stores declaring `capabilities.batch = true`**: `plan`, `pull`/`pull-diff`, and `apply` now group read and write calls into one `read_batch` / `apply_batch` round trip for custom Lua and external store plugins declaring `capabilities.batch = true`, not only built-in stores.
- **Structured Lua plugin error codes**: Preserve `E_*` diagnostic codes (such as `E_STORE_READ`, `E_STORE_TYPE`, `E_STORE_VERIFY`, and `E_TARGET_LOCKED`) surfaced inside Lua runtime errors rather than collapsing them to `E_PLUGIN_CALL`.
- **Linux release static OpenSSL linking**: Pass `OPENSSL_NO_PKG_CONFIG=1`, `OPENSSL_LIB_DIR`, and `OPENSSL_INCLUDE_DIR` in `.github/workflows/release.yml` so Linux release binaries link `libssl.a`/`libcrypto.a` statically without dynamic `libssl.so`/`libcrypto.so` dependencies.

## [0.3.0] - 2026-12-11

### New Features

- **Single-step bidirectional sync planning (`sync --plan`, `--expect-plan`)**: `situ sync` now supports `--plan [--diff]` for read-only combined pull/apply previews with a bound `plan_digest`, and `--expect-plan <digest>` to refuse commit if repository or host state changes between preview and execution (`E_PLAN_CHANGED`).
- **Drift-only background watching (`watch --pull-drift`)**: `situ watch` can now watch two-way store targets and automatically run `pull --only-drift --expect-plan` after debounce, without applying repository edits or masking conflicts.
- **Store shorthand values and opt-in key discovery (`pull_new_keys = "discover"`)**: Store `values` now accept plain TOML literals alongside typed `{ type, value }` tables (with typed rewrites preserved on pull), and store plugins implementing `capabilities.discover` can opt in to pulling newly discovered keys while honoring `allowed_keys`, `constraints`, `pending_activation`, and retired-key tombstones.
- **Cooperative lock helpers and ordered `merge_by` lists**: Shared fragments add `lock_strategy.create = true` and `order = "declared_first"` for keyed list merges across JSON, JSONC, and TOML; Lua plugins gain write-phase cooperative locking via `situ.fs.with_lock(path, fn)`.
- **CLI workflows and manifest capabilities**: Added repository auto-discovery (`SITU_REPO` and parent `situ.toml`), `init`, `profile`, and `completions` commands, redacted interactive `--diff` previews, format-preserving INI patches, `file` `source_glob`, and expanded `when` conditions.

### Improvements

- **`launchd` effector hardening**: Added `ensure_running = true` with `state = running` polling, automatic parent directory creation for in-home `StandardOutPath`/`StandardErrorPath` logs, and `bootstrap` retry on transient `already` races after `bootout`.
- **Platform backends and recovery**: Native Windows file publishing (`CreateFileW` + `SECURITY_ATTRIBUTES`), batched built-in store operations across macOS `CFPreferences` (including `NSGlobalDomain`, `data`, `date`), Linux `dconf`, and Windows `HKCU`, cleanup-intent recovery via `confirm`, safe Lua `pcall`/`xpcall`, and static OpenSSL release builds on Linux.

## [0.2.0] - 2026-12-04

### Improvements

- **Optional `lock_strategy` on shared fragments**: `block` and `patch` resources can now omit `lock_strategy` and rely on atomic same-directory publication with physical identity checks; when `lock_strategy = { file = "..." }` is declared, cooperative file locking is still strictly enforced.
- **Skip missing shared targets (`if_missing = "skip"`)**: Shared `patch` and `block` resources now support `if_missing = "skip"` so application-owned files (such as login-initialized state) are skipped cleanly without creating stub files or ledger claims until the target exists.
- **Nonexistent `HOME` support for read-only previews**: `plan`, `status`, `pull-diff`, and `validate` now resolve a nonexistent `HOME` / `--home` path through existing ancestors without creating the directory on disk, while `apply` creates it only when writing.

## [0.1.0] - 2026-12-04

Initial cross-platform release of `situ` for macOS, Linux, and Windows.

### Highlights

- **Single-binary user-space scope**: Manages current-user configuration files, native user preference stores, and user-level services without privilege elevation or system-wide management.
- **File reconciliation and ledger**: Three-way reconciliation (`Repo x Base x Local`) for `link` (including recursive `source_glob` and `on_remove = "prune"`), `file` (explicit EOL/BOM handling and private permissions), `block`, and format-preserving `patch` (JSON, JSONC, TOML) with isolated `--home` write-escape guards, physical identity and hard-link checks, single-writer worktree locking, persistent `features`, `pull` / `pull-diff`, read-only `watch`, `adopt`, and `migrate-doter`.
- **Built-in stores and effectors**: Native `macos-defaults`, `dconf`, `win-reg` (`HKCU` only; `HKLM` returns `E_STORE_PATH`), `launchd`, `systemd-user`, `win-task` with ownership anchor checks on apply and cleanup, and `exec` (no-shell native execution plus explicit Windows batch contract).
- **Runtime recovery and trust**: Explicit `probe` and `on_input_change` completion modes, `unknown_recovery` policies (`block`, `dedup_op_id`, `overlap_safe`), digest-bound store intent recovery, `situ trust` content hashing, and bidirectional `--expect-plan` plan locks.
- **Extensibility and AI-native CLI**: Embedded Lua 5.4 plugin host with LuaCATS export (`situ schema --lua-meta`), immutable Git plugin lock/cache (`situ plugin`), JSON-over-stdio external plugins, strict separation of static queries (`validate`, `describe`, `schema`, `skill`) from live probes and writes, and `--json` / `--json-events` output.
