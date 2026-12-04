<!--
PR title follows the commit rules in .agents/skills/contribution-flow/SKILL.md:
imperative observable outcome, no Conventional Commits type: prefix, ~70 chars max.
Example: Isolate Windows registry store checks from user hives
-->

## Summary

<!-- Explain why this change is needed and its observable outcome. -->

## Linked Issue

<!-- Replace with Closes #<number>, or remove if no Issue applies. -->

Closes #

## Verification

<!-- Commands run and key scenarios verified. -->

- [ ] Required local gate passes (`make check` and `make test`)
- [ ] Tests cover the change in isolated environments

## Checklist

- [ ] PR title describes the observable outcome and follows repository commit rules
- [ ] Branch is rebased onto latest `origin/main` and intermediate commits are squashed into clean, atomic commit(s) before merge
- [ ] Reconciliation rules in `crates/situ-core` remain OS-independent and static queries have no side effects
- [ ] No unrelated changes mixed in
