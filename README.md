# situ

situ manages configuration files and settings on macOS, Linux, and Windows. It compares the configuration in your repository with the live target and the last state it recorded. If you edit a managed file on the machine, `apply` reports the drift rather than silently overwriting your edit. For bidirectional resources, `pull-diff` lets you inspect changes before pulling them back into the repository.

**Status:** `0.2.0-dev`. Start with an isolated file target.

## Scope

`situ` ships as a single user-space binary and manages configuration owned by the current user:

- Files, links, marked text blocks, and format-preserving JSON, JSONC, and TOML patches (including user-private permissions).
- Native user preference stores: `macos-defaults`, `dconf`, and Windows Registry `HKCU`.
- User-level services and explicit effectors: `launchd` user agents, `systemd --user`, Windows user scheduled tasks (`win-task`), `exec`, and Lua/stdio plugins.

`situ` does not elevate privileges or manage system-wide files (such as `/etc`), machine registry hives (`HKLM`), or system services. Keep privileged system setup in OS-native tooling or separate scripts.

## Try it with one file

From the root of this checkout, build the CLI with Cargo and the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml). The following example uses a POSIX shell. It creates a temporary configuration repository and a separate target directory; it does not install anything in your home directory.

```sh
cargo build --locked -p situ-cli
work=$(mktemp -d)
mkdir -p "$work/repo/editor" "$work/home"
printf 'Hello from situ\n' > "$work/repo/editor/greeting.txt"

cat > "$work/repo/situ.toml" <<'TOML'
repo_id = 'demo'
[units]
editor = 'editor'
TOML

cat > "$work/repo/editor/unit.toml" <<'TOML'
[unit]
name = 'editor'

[[resources]]
type = 'file'
source = 'greeting.txt'
target = '${home}/greeting.txt'
TOML

# Keep the same repository, home, and ledger for every command.
demo() {
  cargo run --quiet --locked -p situ-cli -- \
    --repo "$work/repo" --home "$work/home" --state-dir "$work/state" "$@"
}
demo validate
demo --json plan
```

Review the plan, then copy its `plan_digest` into the next command. `--expect-plan` blocks the write if the plan has changed since you reviewed it.

```sh
demo apply --expect-plan 'PASTE_THE_PLAN_DIGEST_HERE'
cat "$work/home/greeting.txt"
```

The target should contain `Hello from situ`. To see how situ handles a local edit, change that file and run `demo --json plan` again. The repository copy stays unchanged.

## Development

For repository file checks, install hk 2.15 or later and uv, then run `hk install` from this checkout. Use `hk check --all` to check without editing. If the pre-commit hook fixes a file, review and stage the change before retrying.

Run `make check` for formatting, Clippy, and documentation checks; run `make test` for the workspace tests. The [CI workflow](.github/workflows/ci.yml) also lists the Cargo commands for environments without Make. Run the [platform acceptance tests](validation/platform/) in disposable environments when testing native stores or user services.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
