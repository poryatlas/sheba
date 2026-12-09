---
name: multi-model-collab
description: Coordinate implementation, independent verification, and evidence handoffs across Pi, Codex, dsh, and agy.
---

# Multi-model collaboration

## Define the task and routes

1. Pin the worktree, base revision, intended outcome, and acceptance commands. Identify shared files and any decisions that need the lead agent's judgment.
2. Check each intended host and profile with `sheba check --host <host> --cwd <worktree> --json`. Use the configured `sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`, or named profile shim for launch. Record the observed host, version, entry mode, and model when available. If an assigned route is unavailable, report the blocker before changing hosts or models.
3. Use grant-scoped private resources only in authorized sessions. Keep ungated reused daemons such as Codex `app-server` and agy ACP public-only. Leave credential stores and session transcripts closed. Share sanitized evidence with each collaborator and keep machine-private config and credential values out of task briefs, diffs, and logs.

## Assign work and accept evidence

- The lead agent owns scope, risk decisions, integration, and final acceptance. Give each implementer an exclusive write scope and a testable outcome. Give an independent reviewer a stable diff, its base and head, and the invariants to challenge.
- Hand off the exact revision or worktree, changed files, commands, exit results, and observable evidence. Include unresolved findings and prerequisites that blocked a check. Use synthetic fixtures when a failure involves private resources or credentials.
- Report execution status separately from capability state. Record `projected`, `enumerated`, and `selected` separately for each observed host and entry mode. Require selection evidence from the relevant runtime and verify terminal and orchestrator sessions independently.
- Review disputed findings against the same revision and rerun the smallest check that can resolve them. Preserve remaining uncertainty in the handoff.
