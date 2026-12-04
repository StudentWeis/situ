# situ

situ manages configuration files and settings on macOS, Linux, and Windows. It compares the configuration in your repository with the live target and the last state it recorded. If you edit a managed file on the machine, `apply` reports the drift rather than silently overwriting your edit. For bidirectional resources, `pull-diff` lets you inspect changes before pulling them back into the repository.

**Status:** `0.1.0-dev` (preparing `0.1.0`). Start with an isolated file target.

## Restricted elevation scope (`0.1.0`)

`situ` routes privileged operations through a separate, non-general-purpose worker (`situ-elevation-worker`) using one OS authorization session per `apply`. In `0.1.0`, the restricted worker supports:

- Whole private files (inspect, create, and digest-bound replacement) inside a fixed administrator-provisioned directory (`/etc/situ/managed` on Linux, `/private/etc/situ/managed` on macOS, `C:\SituProtected\managed` on Windows).
- One-way private document edits inside that same directory: disjoint JSON, JSONC, and TOML field patches plus marked text blocks, preserving unrelated edits and comments while rejecting stale managed preimages.
- Windows `REG_DWORD` values under the fixed protected machine key `HKLM\SOFTWARE\SituManagedData`.

Privileged effectors, system-level service managers, arbitrary `HKLM` paths or other registry value types, and arbitrary system file paths are deferred beyond `0.1.0` and return `E_ELEVATION_REQUIRED`.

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

Run `make check` for formatting, Clippy, and documentation checks; run `make test` for the workspace tests. The [CI workflow](.github/workflows/ci.yml) also lists the Cargo commands for environments without Make. Run the [platform acceptance tests](validation/platform/) in disposable environments when testing the registry, services, or privilege elevation.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
