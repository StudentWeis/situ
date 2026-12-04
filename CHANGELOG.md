# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Breaking Changes

- **User-space scope only**: Removed `situ-elevation` and the `situ-elevation-worker` binary so `situ` ships as a single user-space binary without privilege elevation.
- **Manifest, Lua, and protocol cleanup**: Removed `elevate` from file/patch/block resources and Lua `situ.CommandOptions`, removed `requires_elevation` from store `Capabilities`, and restricted `win-reg` to `HKCU` (`HKLM` paths now return `E_STORE_PATH`).

## [0.1.0] - 2026-12-04

Initial cross-platform release of `situ` and `situ-elevation-worker` for macOS, Linux, and Windows.

### Highlights

- **File reconciliation and ledger**: Three-way reconciliation (`Repo x Base x Local`) for `link` (including recursive `source_glob` and `on_remove = "prune"`), `file` (explicit EOL/BOM handling and private permissions), `block`, and format-preserving `patch` (JSON, JSONC, TOML) with isolated `--home` write-escape guards, physical identity and hard-link checks, single-writer worktree locking, persistent `features`, `pull` / `pull-diff`, read-only `watch`, `adopt`, and `migrate-doter`.
- **Built-in stores and effectors**: Native `macos-defaults`, `dconf`, `win-reg` (`HKCU` and fixed-key `HKLM`), `launchd`, `systemd-user`, `win-task` with ownership anchor checks on apply and cleanup, and `exec` (no-shell native execution plus explicit Windows batch contract).
- **Runtime recovery and trust**: Explicit `probe` and `on_input_change` completion modes, `unknown_recovery` policies (`block`, `dedup_op_id`, `overlap_safe`), digest-bound store intent recovery, `situ trust` content hashing, and bidirectional `--expect-plan` plan locks.
- **Extensibility and AI-native CLI**: Embedded Lua 5.4 plugin host with LuaCATS export (`situ schema --lua-meta`), immutable Git plugin lock/cache (`situ plugin`), JSON-over-stdio external plugins, strict separation of static queries (`validate`, `describe`, `schema`, `skill`) from live probes and writes, and `--json` / `--json-events` output.
- **Restricted elevation scope in 0.1.0**: Single-session restricted worker (`situ-elevation-worker`) supporting private whole files and one-way private JSON, JSONC, TOML field patches and marked text blocks inside a fixed administrator-provisioned directory (`/etc/situ/managed` on Unix, `C:\SituProtected\managed` on Windows), plus Windows `REG_DWORD` values under the fixed protected machine key `HKLM\SOFTWARE\SituManagedData`. Privileged effectors, system-level service managers, arbitrary `HKLM` paths/types, and arbitrary system file paths are deferred beyond 0.1.0.
