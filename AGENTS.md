# situ

situ reconciles configuration on macOS, Linux, and Windows. Use English for documentation, comments, CLI text, and commit messages. Do not push or publish without authorization.

- Run `make check` and `make test` from the repository root. Use the dependency versions in `Cargo.lock`.
- Keep reconciliation rules in `crates/situ-core` independent of the operating system. The CLI lives in `crates/situ-cli`. Static queries must not load plugins, execute commands, or update the ledger.
- Keep `situ` scoped to current-user configuration files, user stores, and user services; do not add privilege elevation or system-wide management.
- Run file tests in isolated directories. Use dedicated disposable environments for native registry, defaults/dconf, and user-service acceptance.
- Follow [contribution-flow](.agents/skills/contribution-flow/SKILL.md) for branches, commits, PRs, pre-merge squash-rebase, and merge authorization.
