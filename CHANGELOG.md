# Changelog

All notable changes to this project will be documented in this file.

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
