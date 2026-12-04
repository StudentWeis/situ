# situ

situ reconciles configuration on macOS, Linux, and Windows. Use English for documentation, comments, CLI text, and commit messages. Do not push or publish without authorization.

- Run `make check` and `make test` from the repository root. Use the dependency versions in `Cargo.lock`.
- Keep reconciliation rules in `crates/situ-core` independent of the operating system. The CLI lives in `crates/situ-cli`. Static queries must not load plugins, execute commands, or update the ledger.
- Run file tests in isolated directories. Use dedicated environments for registry, service, and elevation acceptance. The owner may explicitly authorize a single macOS private-file elevation test on the current Mac: use the [host fixture](validation/platform/macos-elevation.py) from a non-root terminal, require an unused policy root, and remove the test installation afterwards. This exception does not cover existing configurations, service management, or changes to sudo policy.
- Follow [contribution-flow](.agents/skills/contribution-flow/SKILL.md) for branches, commits, PRs, pre-merge squash-rebase, and merge authorization.
