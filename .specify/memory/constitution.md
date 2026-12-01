# Sheba Constitution

## Core Principles

### I. Unmodified Native Hosts & Launch-Time First
Sheba MUST manage unmodified native Coding Agent hosts (`Pi`, `Codex CLI`, `dsh`, `agy`) strictly through official configuration surfaces, public CLI flags, environment variables, and exported launch-time shims (`sheba export-bin` + `_launch` -> `os.execve`). Sheba MUST NOT patch host binaries or treat another tool's trust decision (`mise trust`, `direnv allow`) as a Sheba private-resource `grant`. Launch-time projection and dedicated Sheba-owned artifacts MUST be preferred over mutating shared mutable host config files.

### II. Three-Tier Scopes, Fail-Closed Visibility & Final-State Authorization
Configuration MUST resolve across three strict layers — Git-synced Global (`global/config.toml`), Machine-Local (`$XDG_CONFIG_HOME/sheba/host.toml`, `0600` inside `0700` dir, never in Git), and untrusted Project (`<worktree>/sheba.toml`) — using two-phase resolution: Phase 1 preference merge with provenance, followed by Phase 2 Final-State Authorization Gate evaluated on the final effective selection and final host `cwd`/arguments. Any machine-private provider, endpoint, plugin, or resource MUST default to `visibility = "granted-projects"` (failing closed with `exit 4` when ungranted). Clone grants MUST bind `clone-id`, verified Git `common-dir` `(realpath, st_dev, st_ino)`, and worktree reverse `gitdir` back-pointer verification so copied clones and copied linked worktrees fail closed. Reused multi-thread daemons (such as `codex app-server`) without active per-thread workspace authorization MUST keep Sheba-managed env bindings and discoverable Sheba resources strictly `public`-only and fail closed (`exit 4`) on `granted-projects` profiles.

### III. Zero-Secret-Open & Safe Local I/O
Sheba MUST NEVER store plaintext secrets in Git, project declarations, exported shims, logs, or JSON output, and MUST maintain zero readable opens (`open() == 0`) of native credential or session files (`auth.json`, OS keychains, `sessions/`), bounded up to the successful `os.execve` handoff in `_launch`. Early metadata probes (`--version`, `--help`) MUST pass through before config/grant checks using a fixed minimal environment (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL=C`). All local file reads and writes MUST resolve relative to authorized roots via Python stdlib `dir_fd`, `O_NOFOLLOW`, and `lstat`/`fstat`, rejecting `..` escapes, symlinks, hardlinked targets (`st_nlink > 1`), and non-regular files. Read-only `sheba check` / `sheba doctor` MUST perform zero disk writes and create zero lock files.

### IV. Capability-Gated Native Writes & Deterministic Recovery
Writes to shared mutable native host files MUST be admitted independently per `host@version x target` and ONLY when both version-level `L2` exclusive write-window evidence and per-operation write-window verification plus in-lock re-read pass; unverified targets MUST stay read-only with redacted diff and native guidance without stalling launch-time delivery. Every write-capable target MUST enforce 3-way `(B, C, D)` drift rules, explicit `claim` before first write to existing unowned fields, the native credential-reference projection guard (`$VAR` / `${VAR}` only), byte-preserving span edits, ledger-only `claim`/`release` blocked by unresolved `pending`, single `state.lock` + `v1/ledger.json` atomic commits, 3-rule `sheba recover`, and zero `.bak.*` litter in host directories.

### V. Headless Stdlib-First CLI Core & Thin Clients
All configuration merging, policy enforcement, safe file I/O, shim lifecycle, and drift control MUST reside in the headless Python 3.12+ stdlib-first CLI core (`src/sheba/`) exposing structured `--json` outputs and deterministic semantic exit codes (`0`–`6`). Exported shims, `MuxAdapter`, `ReviewBridge v1`, and `sheba.nvim` MUST remain thin clients over the CLI core. Sheba MUST NOT introduce a standalone fullscreen TUI, a resident process/session supervisor, or a third-party npm/pnpm package lock publisher.

### VI. Honest Evidence Vocabularies & Repository Hygiene
Verification reporting MUST keep test execution record statuses (`PASS`, `FAIL`, `BLOCKED`, `NOT RUN`) strictly separate from capability evidence states (`passed`, `failed`, `unmet`, `unverified`). Missing binaries, unavailable OS tracers, or skipped tests MUST log `BLOCKED` and keep capabilities `unverified` (never `PASS`). Lower evidence tiers (`L0`/`L1`) MUST NEVER vouch for higher tiers (`L2`/`L3`), and terminal runs MUST NEVER vouch for orchestrator threads. Contributors MUST NEVER develop directly on `main`, MUST follow Conventional Commits 1.0 with valid author identity, MUST keep temporary/runtime/sensitive files (`host.toml`, `auth.json`, `v1/ledger.json`, `v1/shims.json`, `reviews/*.request|result.json`, etc.) out of Git, and MUST keep English documentation authoritative (`README.md`, `ROADMAP.md`, `docs/DESIGN.md`, `CONTRIBUTING.md`) with only optional `README.zh-CN.md`.

## Technology & Security Constraints

- **Runtime & Packaging**: Python 3.12+ stdlib-first under `src/sheba/`, packaged as a prebuilt wheel installable without `sudo` via `uv` (`--no-build`) with `uv.lock` pinned (`uv run --frozen --offline` for lint, format, and pytest).
- **Threat Model Scope (`v0.1`–`v0.4`)**: Single user on a local workstation controlling config, state, and Git worktrees; repository-supplied `sheba.toml`, repo paths, and native mixed configs are untrusted input. Out-of-scope hardening (same-UID concurrent adversaries, mount-namespace spoofing, extended OS ACL proofs, power-loss `fsync` proofs, runtime credential proxies) MUST NOT be overclaimed.
- **Semantic Exit Codes**: `0` success, `1` reserved for future CI policy/drift failure, `2` invalid CLI/schema/privilege/permissions/collision/recursion error, `3` missing binding/profile/resource/env reference, `4` visibility/grant denial/drift/lock/conflict/unverified write window, `5` missing/incompatible host or mux/editor backend, `6` I/O failure or invalid `ReviewResult v1`.
- **Safe Invocation**: Shims (`_launch`), `MuxAdapter`, and `ReviewBridge v1` MUST pass literal `argv` arrays via `execve` (zero `/bin/sh -c` interpolation) and pass Neovim review paths strictly through `vim.env` with `-c 'lua ...' --`.

## Development Workflow & Quality Gates

- **Branching & Hooks**: Work strictly on topic branches (`feat/...`, `fix/...`, `docs/...`, `chore/...`, or numbered feature branches `NNN-...`) with `git config --local core.hooksPath .githooks` enabled.
- **Repository Guardrails**: Every commit MUST pass `.githooks/pre-commit`, `.githooks/commit-msg`, `git diff --check`, and locked `.github/scripts/verify_repo.py` (forbidden paths, secret scan, and committed GFM Markdown link/anchor verification).
- **Milestone Exit Gates**: Features MUST align with `docs/DESIGN.md` and `ROADMAP.md` release boundaries. For `v0.1`, the required release gate (`test_config_visibility.py`, `test_shims.py`, `test_secret_boundary.py`, `test_host_evidence.py::test_pi_v01_launch`, `test_host_evidence.py::test_codex_v01_launch`) stays decoupled from per-target native-file write admission (`test_sync_recover.py` + `test_<host>_<target>_write_window`).
- **Code Quality (Once `pyproject.toml` Exists)**: `uv run --frozen --offline ruff format --check .`, `uv run --frozen --offline ruff check .`, and `uv run --frozen --offline pytest` MUST pass before merge.

## Governance

This constitution distills the non-negotiable engineering invariants from `docs/DESIGN.md`, `ROADMAP.md`, `AGENTS.md`, `CONTRIBUTING.md`, and `SECURITY.md` for Spec Kit planning and implementation.

- **Supersession & Alignment**: All feature specs (`specs/*/spec.md`), implementation plans (`plan.md`), data models, contracts, tasks, and PR reviews MUST verify compliance with these six principles. Any deliberate exception MUST be explicitly documented and justified in the plan's Complexity Tracking table.
- **Amendment Procedure**: Amendments require an explicit proposal on a topic branch updating `.specify/memory/constitution.md` alongside any affected authoritative doc (`docs/DESIGN.md`, `ROADMAP.md`, `AGENTS.md`) so governance never drifts from top-level specs.
- **Versioning Policy**: Semantic versioning (`MAJOR.MINOR.PATCH`): `MAJOR` for backward-incompatible principle removals or redefinitions, `MINOR` for new principles or materially expanded obligations, `PATCH` for clarifications and wording refinements.
- **Runtime Guidance**: Refer to `AGENTS.md` and `CONTRIBUTING.md` for day-to-day contributor rules, and `docs/DESIGN.md` / `ROADMAP.md` for authoritative architecture and milestone contracts.

**Version**: 1.0.0 | **Ratified**: 2026-12-01 | **Last Amended**: 2026-12-01
