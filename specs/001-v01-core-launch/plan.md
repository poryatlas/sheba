# Implementation Plan: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Branch**: `001-v01-core-launch` | **Date**: 2026-12-01 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from [spec.md](spec.md), aligned with [DESIGN.md](../../docs/DESIGN.md), [ROADMAP.md](../../ROADMAP.md), and [Constitution v1.0.0](../../.specify/memory/constitution.md).

## Summary

Deliver Sheba `v0.1` as a standalone, stdlib-first Python 3.12+ CLI (`src/sheba/`) packaged via `uv` with zero runtime third-party dependencies. Implement two distinct delivery layers cleanly separated at the exit gate:

1. **Required `v0.1` Release Gate**: Safe local I/O (`safeio.py`), 3-tier closed-schema config & provenance (`config.py`), fail-closed visibility, copy-safe clone/worktree grants (`common-dir` + reverse `gitdir` back-pointer) & Phase 2 Final-State Authorization Gate (`policy.py`), zero-write/zero-lock `check`/`doctor` and non-destructive `init`, Pi & Codex `HostAdapter` launch projection + plugin enable/disable (`hosts/pi.py`, `hosts/codex.py`), and T3-Code-callable launcher export (`shims.py`: `export-bin` + `v1/shims.json` SHA-256 manifest + `_launch` with minimal-env probes, T3 session env preservation, private `env_var` scrubbing, and fail-closed `public`-only `codex app-server`).
2. **Capability-Gated Shared Native-File Writes**: Byte-preserving strict JSON span editor (`jsonedit.py`), native credential-reference projection guard, 11-state `(B, C, D)` decision engine, single `state.lock` + `v1/ledger.json`, ledger-only `claim`/`release`, and 3-rule `recover` (`state.py`) — admitted independently per `host@version x target` with version + per-operation write-window proof without stalling `v0.1` launch delivery.

## Technical Context

**Language/Version**: Python 3.12+ (locally verified `cpython-3.12.14` managed by `uv 0.12.13`)

**Primary Dependencies**: Python 3.12 standard library only at runtime (`tomllib`, `json`, `hashlib`, `fcntl`, `os`, `stat`, `subprocess`, `argparse`, `dataclasses`, `pathlib`, `re`); dev-only `pytest` and `ruff` pinned in `uv.lock`

**Storage**: Local files only — TOML configs (`global/config.toml`, `0600` `host.toml`, `<worktree>/sheba.toml`), `0700` state files (`$XDG_STATE_HOME/sheba/state.lock`, `v1/ledger.json`, `v1/shims.json`), and `0700` exported POSIX shims (`$XDG_DATA_HOME/sheba/bin/*`)

**Testing**: `pytest` (`L0` deterministic unit/contract, `L1` hermetic fault-injection + dual-layer Python audit hook & `strace 5.18` zero-secret-open with positive control, `L2` isolated real-host `codex 0.172.0` / optional pinned `pi` with zero real credentials); `ruff format --check` & `ruff check`; locked `.github/scripts/verify_repo.py`

**Target Platform**: Linux and macOS workstations without `sudo` (POSIX `dir_fd`, `O_NOFOLLOW`, `flock`, `os.execve`)

**Project Type**: Standalone headless CLI package (`sheba` console script + `src/sheba/` library)

**Performance Goals**: `sheba _launch` pre-`execve` overhead `< 50 ms` warm on local SSD; `sheba check --json` `< 150 ms` in typical repo

**Constraints**: Offline-capable, zero runtime third-party deps, zero plaintext secrets in Git/shims/logs, zero readable credential/session opens (`open() == 0` up to `execve`), zero disk writes and zero lock files during `check`/`doctor`

**Scale/Scope**: `v0.1` scope covers 2 hosts (`Pi`, `Codex CLI`), 10 CLI subcommands (`check`, `doctor`, `init`, `grant`, `export-bin`, `_launch`, `claim`, `release`, `sync`, `recover`), and 5 core `pytest` suites

## Constitution Check

*GATE: Checked pre-research and re-verified post-Phase 1 design against [Constitution v1.0.0](../../.specify/memory/constitution.md).*

| Principle | Gate Check | Post-Design Status |
| --- | --- | --- |
| **I. Unmodified Native Hosts & Launch-Time First** | No host binary patching; shims use `os.execve`; launch-time plugin toggle & profiles preferred over shared file mutation; no third-party trust treated as `grant`. | **PASS** |
| **II. Three-Tier Scopes, Fail-Closed Visibility & Final-State Authorization** | 3 layers + two-phase resolution; private items default to `granted-projects`; copy-safe `clone-id` + `common-dir` + reverse `gitdir` check; Phase 2 runs on final `cwd`/args; reused `codex app-server` fail-closed `public`-only. | **PASS** |
| **III. Zero-Secret-Open & Safe Local I/O** | Dual-layer audit hook + `strace` (`execve`-bounded); minimal env (`LC_ALL=C`) on early probes; `dir_fd` + `O_NOFOLLOW` + `lstat`/`fstat` rejecting `..`/symlinks/hardlinks; `check`/`doctor` zero writes & zero locks. | **PASS** |
| **IV. Capability-Gated Native Writes & Deterministic Recovery** | Shared native writes decoupled from `v0.1` launch gate and admitted per `host@version x target`; 11-state `(B, C, D)`, credential-ref guard, byte-preserving JSON edits, ledger-only `claim`/`release`, 3-rule `recover`, zero `.bak.*` litter. | **PASS** |
| **V. Headless Stdlib-First CLI Core & Thin Clients** | Zero runtime third-party deps, `--json` contracts, semantic exit codes `0`–`6`, thin POSIX shims; no TUI, no resident supervisor, no npm/pnpm publisher. | **PASS** |
| **VI. Honest Evidence Vocabularies & Repository Hygiene** | Separate `PASS`/`FAIL`/`BLOCKED`/`NOT RUN` vs. `passed`/`failed`/`unmet`/`unverified`; missing `pi` or `strace` logs `BLOCKED` (never `PASS`); branch workflow + hooks + `verify_repo.py` enforced. | **PASS** |

## Project Structure

### Documentation (this feature)

```text
specs/001-v01-core-launch/
├── spec.md                       # Feature specification (US1-US5, FR-001..FR-011)
├── checklists/
│   └── requirements.md           # Specification quality checklist (16/16 pass)
├── research.md                   # Phase 0 environment & architecture decisions
├── plan.md                       # This implementation plan
├── data-model.md                 # Canonical entities, constrained fields & transitions
├── contracts/
│   ├── config-schema.md          # Closed TOML schemas & v1 JSON state schemas
│   └── cli-contract.md           # CLI subcommands, exit codes, JSON & shim contracts
├── quickstart.md                 # Runnable L0/L1/L2 & Day-1 validation guide
└── tasks.md                      # Actionable dependency-ordered tasks (Phase 2)
```

### Source Code (repository root)

```text
pyproject.toml                    # Python 3.12+ standalone wheel, hatchling/uv_build, ruff & pytest config
uv.lock                           # Pinned offline lockfile for dev dependencies (pytest, ruff)
src/sheba/
├── __init__.py                   # Package version & public metadata
├── __main__.py                   # `python -m sheba` entrypoint
├── types.py                      # Enums (ExitCode, Visibility, ExecutionStatus, CapabilityState), core dataclasses
├── safeio.py                     # dir_fd/O_NOFOLLOW traversal, 0600/0700 checks, PathError redaction, atomic replace, flock
├── git_identity.py               # Git common-dir resolution, clone-id safe I/O, reverse gitdir worktree verification
├── config.py                     # 3-layer TOML loader (global/host.toml/sheba.toml), closed-schema checks, Phase 1 merge
├── policy.py                     # Visibility rules, CloneGrant evaluation, Phase 2 Final-State Authorization Gate, env scrub set
├── jsonedit.py                   # Strict RFC 8259 tokenizer/span parser, byte-preserving JSON Pointer editor, cred-ref guard
├── state.py                      # state.lock, v1/ledger.json, 11-state (B,C,D) engine, ledger-only claim/release, 3-rule recover
├── shims.py                      # export-bin collision/SHA-256 manifest (v1/shims.json) & _launch 4-step execve engine
├── cli.py                        # argparse CLI dispatch (check/doctor, init, grant, export-bin, _launch, claim/release/sync/recover)
└── hosts/
    ├── __init__.py               # HostAdapter registry (pi, codex)
    ├── base.py                   # HostAdapter protocol, capability map, subcommand & write-window metadata
    ├── pi.py                     # Pi adapter: native observation, launch projection (PI_OFFLINE=1, --mode rpc, plugins), conditional .pi/settings.json sync
    └── codex.py                  # Codex adapter: native observation, subcommand-aware launch (no --profile on app-server, fail-closed public-only), plugin/feature toggle

tests/
├── conftest.py                   # Hermetic HOME/XDG fixtures, fake host binaries, synthetic canary builders
├── test_config_visibility.py     # L0: 3-layer merge, provenance, privilege rejection, copy-safe clone/worktree grants, Phase 2 gate
├── test_shims.py                 # L0/L1: export-bin collisions/digests/--prune, minimal-env probes, Pi RPC/T3 env, Codex app-server scrubbing/A-B isolation, recursion guard
├── test_secret_boundary.py       # L1: dual-layer audit hook + strace (+ positive control) up to execve, 0644 host.toml, symlink/hardlink/.. rejection, zero lock on check/doctor
├── test_sync_recover.py          # L0/L1: 11-state (B,C,D), cred-ref guard, byte-preserving JSON edits, endpoint mismatch block, in-lock re-read, 4-boundary crash + 3-rule recover
└── test_host_evidence.py         # L2: isolated pinned Pi & Codex launch/plugin-toggle tests + independent per-target write-window admission checks
```

**Structure Decision**: Single standalone Python `src/sheba/` package with cohesive responsibility-isolated modules mirroring [DESIGN.md Section 8](../../docs/DESIGN.md#8-evidence-model-core-test-suites--target-code-layout), adding only one small helper module (`git_identity.py`) to keep Git worktree reverse-pointer verification cleanly unit-testable and decoupled from policy logic.

## Complexity Tracking

No constitution violations — table intentionally empty.
