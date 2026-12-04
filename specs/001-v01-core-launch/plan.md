# Implementation Plan: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Branch**: `001-v01-core-launch` | **Date**: 2026-12-01 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from [spec.md](spec.md), aligned with [DESIGN.md](../../docs/DESIGN.md), [ROADMAP.md](../../ROADMAP.md), and [Constitution v1.1.0](../../.specify/memory/constitution.md).

## Summary

Deliver Sheba `v0.1` as a standalone, stdlib-first Python 3.12+ CLI (`src/sheba/`) packaged via `uv` with zero runtime third-party dependencies, separating **CI merge gate**, **`v0.1` launch release gate**, and **per-target shared native-file write admission**:

1. **Required `v0.1` Release Gate**: Safe local data-file I/O (`safeio.py`), span-preserving `0600` TOML grant/identity editor (`tomledit.py`), copy-safe Git `common-dir` + retained `CloneIdentityRecord` + reverse `gitdir` identity with non-clobbering re-grant allocation (`git_identity.py`), 3-tier closed-schema config (rejecting reserved host/T3 env-var collisions and `[hosts.codex.instances.public]`) & Phase 1 provenance merge (`config.py`), Phase 2 Final-State Authorization Gate (conjunctive per-item transitive visibility & typed scopes) & unauthorized private provider/MCP `env_var` scrub-set (`policy.py`), zero-write/zero-lock `check`/`doctor` (write-free version metadata + read-only `v1/ledger.json` baseline observation + independent `config_observe_status` + `native_trust`/`host_managed_policy` + `cwd`-verified `CapabilityState` `--evidence -`) and non-destructive `init`, Pi & Codex `HostAdapter` launch projection (with short/long alias normalization, `--oss`/`--local-provider` rejection, and 3-category Codex backend isolation) + real plugin enable/disable (`hosts/pi.py`, `hosts/codex.py`), and T3-Code-callable launcher export (`shims.py`: all 4 reserved names pre-check, zero-write/zero-lock `--dry-run` with read-only ownership conflict check, `state.lock`-serialized multi-`bin_dir` `v1/shims.json` SHA-256 merge, `shlex.quote`, 4-step `_launch` with full-manifest PATH-loop `exit 2` vs. missing-host `exit 5`, `LC_ALL=C` minimal-env standalone probes, Pi `PI_OFFLINE=1`/`--mode rpc`/T3 env, and pre-`execve` env-disjointness + post-scrub required `env_var` `exit 3` checks).
2. **Capability-Gated Shared Native-File Writes**: Strict RFC 8259 byte-preserving JSON span editor (`jsonedit.py`), pre-diff credential-ref guard on ALL targets, unverified Target B redacted diff + native guidance before admitted-target private-write fencing, shared/Git file private write fence (`create`/`update`), 11-row `(B, C, D)` decision engine, single `state.lock`, interoperable `0600` `v1/ledger.json`, ledger-only `claim`/`claim --accept-current`/`release` (refusing `pending`), TTY/`--yes` (planned writes only; `noop` exits `0`) + per-operation write window & in-lock re-read across BOTH `sync` and `recover`, and 4-boundary + 3-rule `recover` (`state.py`) — admitted independently per `host@version x target` with version `L2` exclusive write-window proof + real state-changing `L2` write test without stalling `v0.1` launch delivery.

## Technical Context

**Language/Version**: Python 3.12+ (locally verified `cpython-3.12.14` managed by `uv 0.12.13`)

**Primary Dependencies**: Python 3.12 standard library only at runtime (`tomllib`, `json`, `hashlib`, `fcntl`, `os`, `stat`, `subprocess`, `argparse`, `dataclasses`, `pathlib`, `re`, `shlex`); dev-only `pytest` and `ruff` pinned in `uv.lock`

**Storage**: Local files only — `0700` private directories (`$XDG_CONFIG_HOME/sheba`, `$XDG_STATE_HOME/sheba`, `$XDG_DATA_HOME/sheba/bin`) and `0700` executable shims; `0600` ordinary private files (`host.toml`, `v1/ledger.json`, `v1/shims.json`); `state.lock` lockfile; Git-tracked `global/config.toml` and `<worktree>/sheba.toml`

**Testing**: `pytest` (`L0` deterministic unit/contract, `L1` hermetic fault-injection + in-process CLI audit hook & `strace 5.18` dual-layer zero-secret-open with positive controls, `L2` isolated real-host `codex 0.172.0` live same-process A/B `app-server` + local fixture marketplace plugin AND pinned `pi` inference-free RPC `get_state`/`get_commands` + local fixture extension); `ruff format --check` & `ruff check`; offline prebuilt wheel install check; locked `.github/scripts/verify_repo.py`

**Target Platform**: Linux and macOS workstations without `sudo` (POSIX `dir_fd`, `O_NOFOLLOW`, `flock`, `os.execve`)

**Project Type**: Standalone headless CLI package (`sheba` console script + `src/sheba/` library)

**Performance Goals**: Warm local-SSD end-to-end median (p50 across 10 timed runs after 2 warm-ups in a 50-file isolated Git repo with 3-layer config): `sheba _launch` handing off to native `/bin/true` (strict upper bound on pre-`execve` overhead) `< 50 ms`; `sheba check --json` `< 150 ms` (recorded as a diagnostic benchmark in release-gate verification)

**Constraints**: Offline-capable (with populated local `uv` cache for dev runs), zero runtime third-party deps, zero plaintext secrets in Git/shims/logs/`host.toml`, zero readable credential/session opens (`open() == 0` up to `execve`), zero disk writes and zero lock files during `check`/`doctor`

**Scale/Scope**: `v0.1` scope covers 2 hosts (`Pi`, `Codex CLI`), 10 CLI subcommands (`check`, `doctor`, `init`, `grant`, `export-bin`, `_launch`, `claim`, `release`, `sync`, `recover`), and 5 core `pytest` suites

## Constitution Check

*GATE: Evaluated against [Constitution v1.1.0](../../.specify/memory/constitution.md) post-Phase 1 design.*

| Principle | Gate Verification Against Constitution `v1.1.0` | Status |
| --- | --- | --- |
| **I. Unmodified Native Hosts, Launch-Time First & Shim Ownership** | Unmodified Pi & Codex via official CLI/config/shims (`os.execve`); verified launch-time projection used whenever sufficient; `export-bin` pre-checks all 4 reserved names + profile `shim_name`s (`exit 2`, zero writes), verifies marker + `v1/shims.json` SHA-256 on refresh/`--prune` (`exit 4`), embeds zero secrets. | **PASS** |
| **II. Three-Tier Scopes, Fail-Closed Visibility, Revocable Projection & Final-State Authorization** | 3 closed layers (forbidding reserved host/T3 names in `env_var` and `[hosts.codex.instances.public]`) + Phase 1 provenance merge + Phase 2 conjunctive per-item authorization (`project-opt-in` via `sheba.toml`/`clone_overrides`/profile propagating to transitively required provider/instance while bare CLI alone exits `4`; `granted-projects` via `"*"` or typed scopes) on final `cwd`, normalized short/long args (rejecting `--oss`/`--local-provider` `exit 2` and `--worktree` `exit 4`), transitive deps & endpoint locks; copy-safe `clone-id` + retained non-authorizing `CloneIdentityRecord` + `common-dir` + reverse `gitdir` with non-clobbering re-grant ID allocation & interrupted-grant retry; normal `_launch` strips unauthorized non-`public` `host.toml` provider/MCP `env_var`s, asserts pre-`execve` disjointness + post-scrub required `env_var` presence (`exit 3`), and emits zero extra stdout; 3-category full-subcommand Codex backend isolation (verified standalone `--no-daemon`, strictly `public`-only Sheba-spawned foreground `codex app-server` stripping ALL non-`public` `env_var`s and rejecting `granted-projects` & `project-opt-in`, and fail-closed `exit 4` on `app-server daemon *`/`app-server proxy`/`remote-control`/`exec-server *`/`--remote`/`--code-mode-host`/`--worktree`/unknown/unverified-standalone). | **PASS** |
| **III. Zero-Secret-Open & Safe Local I/O** | `host.toml` `uid == euid` + `0600` in `0700` dir (`exit 2`), plaintext key rejection (`exit 2`), redacted `local.line.X.column.Y`; `open() == 0` on credentials/sessions up to `execve`; standalone probes (`--version`/`-V`/`--help`/`-h`) strictly after recursion & binary check with fixed `LC_ALL=C` minimal env; `dir_fd`/`O_NOFOLLOW`/`st_nlink == 1` across all local data-file opens (incl. managed policies); `check`/`doctor` zero writes, zero locks, write-free version inspection. | **PASS** |
| **IV. Capability-Gated Native Writes & Deterministic Recovery** | Per-`host@version x target` admission via `WriteTargetAdmission` (`L2` exclusive window + real state-changing `L2` write; one target never vouches for another) + per-op window & in-lock re-read; pre-diff credential-ref guard on ALL targets (incl. unverified Target B -> `exit 4`, zero diff); shared/Git private write fence on `create`/`update`; 11-row `(B, C, D)`, byte-preserving JSON edits, ledger-only `claim`/`claim --accept-current`/`release` blocked by `pending`, 4-boundary + 3-rule `recover`, zero `.bak.*` litter. | **PASS** |
| **V. Headless Stdlib-First CLI Core & Thin Clients** | Python 3.12+ stdlib-first `src/sheba/` core, `--json` contracts, semantic exit codes `0`–`6`, thin POSIX shims (`shlex.quote`); zero TUI, zero resident supervisor, zero npm/pnpm lock publisher, zero session-transcript scanning. | **PASS** |
| **VI. Honest Evidence, Observable Facts & Repository Hygiene** | `Declared` / `On-Disk` / `Runtime Observed` separated; read-only drift `exit 0` (`drifted: true`), write drift/conflict `exit 4` with `claim --accept-current` `exit 0` carve-out; CI merge gate, `v0.1` release gate (requiring BOTH Pi & Codex real `L2` + dual-layer audit positive controls; absent host/tracer -> `BLOCKED`/`unverified`, release gate unmet), and per-target write admission cleanly separated. | **PASS** |

## Project Structure

### Documentation (this feature)

```text
specs/001-v01-core-launch/
├── spec.md                       # Feature specification aligned with Constitution v1.1.0
├── checklists/
│   └── requirements.md           # Specification quality checklist (16/16 verified)
├── research.md                   # Phase 0 toolchain & architecture decisions
├── plan.md                       # This implementation plan
├── data-model.md                 # Canonical entities, constrained fields & transitions
├── contracts/
│   ├── config-schema.md          # Closed TOML schemas & interoperable v1 JSON state schemas
│   └── cli-contract.md           # CLI subcommands, exit codes, JSON, shim & recovery contracts
├── quickstart.md                 # Reproducible L0/L1/L2, wheel-install & Day-1 validation guide
└── tasks.md                      # Actionable dependency-ordered tasks (Phase 2)
```

### Source Code (repository root)

```text
pyproject.toml                    # Python 3.12+ standalone wheel, zero runtime deps, ruff & pytest config
uv.lock                           # Pinned lockfile for dev dependencies (pytest, ruff)
src/sheba/
├── __init__.py                   # Package version & public metadata
├── __main__.py                   # `python -m sheba` entrypoint (use `sheba` console launcher or `python -B -m sheba` / `PYTHONDONTWRITEBYTECODE=1` for strict zero-write diagnostics across all layouts)
├── types.py                      # Enums, redacted error types, core dataclasses
├── safeio.py                     # dir_fd/O_NOFOLLOW/st_nlink==1 data-file I/O, 0600/0700 checks, atomic replace, flock
├── tomledit.py                   # Pure-Python span-preserving TOML editor for 0600 host.toml grant/revoke + tomllib diff verification
├── git_identity.py               # Git common-dir resolution, reverse gitdir check, non-clobbering clone-id allocation
├── config.py                     # 3-layer closed-schema TOML loader (global/host.toml/sheba.toml), Phase 1 merge & provenance
├── policy.py                     # Visibility/project-opt-in/grants, Phase 2 Final-State Auth Gate, provider+MCP env scrub set, pre-diff credential-ref guard, shared-file private fence
├── jsonedit.py                   # Strict RFC 8259 tokenizer/span parser & byte-preserving JSON Pointer editor
├── state.py                      # state.lock, interoperable 0600 v1/ledger.json, 11-row (B,C,D) engine, ledger-only claim/release, 4-boundary & 3-rule recover
├── shims.py                      # export-bin (4 reserved names, --dry-run zero writes, multi-bin_dir v1/shims.json, shlex.quote) & 4-step _launch engine
├── cli.py                        # argparse CLI dispatch (check/doctor, init, grant, export-bin, _launch, claim/release/sync/recover)
└── hosts/
    ├── __init__.py               # HostAdapter registry (pi, codex)
    ├── base.py                   # HostAdapter protocol, HostAdapterCapability, WriteTargetAdmission, auth-field declarations
    ├── pi.py                     # Pi adapter: write-free observation, PI_OFFLINE=1, --mode rpc, --no-extensions + explicit -e plugin toggle, conditional .pi/settings.json sync
    └── codex.py                  # Codex adapter: write-free observation, full-subcommand/alias normalization (rejecting --oss/--local-provider exit 2 and --worktree exit 4), 3-category backend matrix (verified standalone --no-daemon; foreground app-server strictly public-only stripping ALL non-public env_vars and rejecting granted-projects & project-opt-in, no --profile; app-server daemon */proxy/remote-control/exec-server */--remote/--code-mode-host/unknown/unverified-standalone fail closed exit 4), [plugins."id@marketplace"].enabled toggle

tests/
├── conftest.py                   # Hermetic HOME/XDG fixtures, fake host binaries, local Pi extension & Codex marketplace plugin fixtures, synthetic canaries
├── test_config_visibility.py     # L0: 3-layer merge (caller-wins/profile-wins), project-opt-in, tomledit grant/revoke, copied main clone new clone_id vs copied linked worktree exit 4, Phase 2 gate
├── test_shims.py                 # L0/L1: 4 reserved names, --dry-run zero writes, marker+SHA-256 refresh/--prune, shlex.quote, standalone vs mixed probes, Pi RPC/T3 env, dual-path provider+MCP env scrubbing, recursion guard
├── test_secret_boundary.py       # L1: real CLI subprocess audit hook + strace (+ positive controls) up to execve across ALL shipped v0.1 CLI subcommands (read-only/refusal paths for sync commands when registered), zero canary leaks (auth.json/keychain/sessions/), 0644 host.toml exit 2, zero lock on check/doctor, safe data-file opens
├── test_sync_recover.py          # L0/L1: pre-diff cred-ref guard on Target A & unverified Target B, Target B redacted diff on valid refs + private D, shared/Git private fence on admitted create/update, 11-row (B,C,D), byte-preserving JSON edits, non-TTY noop exit 0 vs planned writes exit 4, recover no-pending fast path (exit 0, zero locks even without write window) + sync/recover in-lock re-read, 4-boundary + 3-rule recover, full admitted-write dual-layer audit
└── test_host_evidence.py         # L2: pinned-version/digest verified Pi (RPC get_state/get_commands plugin toggle) & Codex (fixture marketplace plugin, live single-PID app-server A/B thread/start & config/read verifying (provider, model), default bare codex with running daemon, and private-profile standalone --no-daemon / fail-closed admission) + per-target write-window tests
```

**Structure Decision**: Single standalone Python `src/sheba/` package mirroring [DESIGN.md Section 8](../../docs/DESIGN.md#8-evidence-model-core-test-suites--target-code-layout), with two focused internal helper modules (`git_identity.py` and `tomledit.py`) keeping Git reverse-pointer identity and span-preserving `host.toml` grant editing cleanly isolated and unit-testable.

## Complexity Tracking

No constitution violations — table intentionally empty.
