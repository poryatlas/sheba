# Research & Technical Decisions: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **Date**: 2026-12-01

## 1. Local Toolchain & Host Environment Findings (Verified Read-Only)

| Tool / Binary | Local Probe Result | Impact on `v0.1` Implementation & Testing |
| --- | --- | --- |
| **Python 3.12+** | `cpython-3.12.14` installed via `uv 0.12.13` (system `/usr/bin/python3` is `3.8.17`) | Package MUST require `>=3.12` in `pyproject.toml`, pin `uv.lock`, and run all lint/test commands via `uv run --frozen --offline` (never relying on system `python3`). |
| **Git** | `git version 2.50.0` | Supports standard `git rev-parse --git-common-dir`, `--git-dir`, `--show-toplevel`, and linked worktree `<common-dir>/worktrees/<name>/gitdir` back-pointers. |
| **OS Syscall Tracer** | `strace 5.18` available | Enables real `L1` dual-layer zero-secret-open verification (Python `sys.addaudithook` + `strace -f -e trace=file,openat,openat2,execve` with positive control) right on the local workstation. |
| **Codex CLI** | `codex-cli 0.172.0` available (`codex --help`, `codex app-server --help` inspected read-only) | Confirmed `codex app-server` still does **not** accept `--profile`; supports `-c/--config <key=value>`, `--enable`/`--disable <FEATURE>`, and **`--print-startup-config`** (prints validated startup config JSON without launching network/inference — ideal for offline isolated `L2` verification!). Top-level `codex` also provides `plugin`, `exec`, `mcp`, and `-C`/`--cd`. |
| **Pi Coding Agent** | Not on default `PATH` (`pi: command not found`) | `test_pi_v01_launch` MUST accept an isolated pinned binary path via explicit test env var (e.g. `SHEBA_TEST_PI_BIN`) and log `BLOCKED` / keep Pi `L2` `unverified` whenever absent (never faking `PASS`). |

## 2. Key Architecture & Implementation Decisions

### Decision 1: Stdlib-First Python 3.12+ Core & Packaging
- **Decision**: Zero runtime third-party dependencies in `src/sheba/` (use stdlib `tomllib`, `json`, `hashlib`, `os`, `stat`, `fcntl`, `subprocess`, `argparse`, `dataclasses`, `pathlib`, `re`, `sys`). Dev dependencies limited strictly to `pytest` and `ruff`, locked in `uv.lock`. Build backend: `hatchling` or `uv_build` producing a pure-Python wheel installable offline without `sudo`.
- **Rationale**: Eliminates supply-chain bloat, keeps `_launch` startup latency minimal (single-digit milliseconds overhead before `os.execve`), and matches [Constitution Principle V](../../.specify/memory/constitution.md#v-headless-stdlib-first-cli-core--thin-clients).
- **Alternatives considered**: `click`/`typer` + `pydantic` + `tomlkit` — rejected for `v0.1` because import overhead hurts `_launch` shim startup speed and adds avoidable wheel dependencies; stdlib `argparse` + explicit closed-schema validators + pure-Python JSON span editor are fast, deterministic, and easy to audit.

### Decision 2: Safe Local I/O Primitives (`safeio.py`)
- **Decision**: Implement per-segment relative directory traversal (`os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`), `fstat` ownership/mode checks (`uid == euid`, `0700` private dir, `0600` `host.toml`), regular-file + `st_nlink == 1` enforcement, redacted error messages (`PathError` never echoing private paths or raw OS error bodies), atomic same-dir staging (`.sheba-tmp-<hash>-<txid>`, `0600`, `fsync`, `os.replace`), and non-blocking `fcntl.flock` (`LockBusy` vs. `Conflict`) used **exclusively** by mutating commands.
- **Rationale**: Distills proven workstation safety primitives without importing package-publisher or supervisor complexity; guarantees read-only `check`/`doctor` perform zero disk writes and create zero lock files.
- **Alternatives considered**: `Path.resolve()` + `open()` — rejected because `resolve()` silently follows symlinks and allows TOCTOU path escapes out of untrusted repos.

### Decision 3: Copy-Safe Clone & Worktree Identity Verification
- **Decision**: On first `sheba grant`, create a random `clone-id` (32-char lowercase hex) in `<common-dir>/sheba-clone-id` (safe-opened relative to `common-dir`) and persist `(clone_id, common_dir_realpath, common_dir_st_dev, common_dir_st_ino)` in `host.toml` `[grants.<clone_id>]`. On every grant check:
  1. Resolve `<worktree>/.git` without following symlinks.
  2. If directory (main worktree): verify its `(realpath, st_dev, st_ino)` matches the granted `common-dir` and `sheba-clone-id` matches.
  3. If regular file (linked worktree): parse `gitdir: <path>`, verify it resolves to `<common-dir>/worktrees/<name>`, verify `<common-dir>` identity + `sheba-clone-id`, AND read `<common-dir>/worktrees/<name>/gitdir` verifying that its canonical path resolves back to `<worktree>/.git`!
- **Rationale**: Registered linked worktrees pass automatically; both `cp -a repoA repoB` (different `common-dir` path/inode) and `cp -a wt1 wt1_copy` (reverse `gitdir` pointer still points to `wt1/.git`, not `wt1_copy/.git`) fail closed with `exit 4` and emit distinct recovery guidance.
- **Alternatives considered**: `clone-id` file alone — rejected because copying `.git` copies the ID and leaks grants.

### Decision 4: Thin POSIX Shims, SHA-256 Manifest Ownership & `_launch` Boundary
- **Decision**: Export deterministic POSIX shims (`0700`) containing `# managed-by: sheba export-bin` and `exec '<sheba_abs_path>' _launch --host <host> [--profile <name>] -- "$@"`, storing exact generated SHA-256 digests in `$XDG_STATE_HOME/sheba/v1/shims.json`.
  - Pre-write collision check validates all reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) and all configured profile `shim_name`s (`^[a-z0-9][a-z0-9._-]{0,63}$`) before writing a single file (`exit 2`).
  - `_launch` runs strict 4-step order: (1) recursion guard (`SHEBA_SHIM_DEPTH` + resolved host binary `(st_dev, st_ino)`/realpath vs export bin dir) & trusted host binary lookup; (2) exact standalone `--version`/`-V`/`--help`/`-h` passthrough using fixed minimal env (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL=C`); (3) subcommand & effective final `cwd` detection (parsing `--cwd` / `-C` / `--cd`), Phase 1 merge, Fail-Closed Daemon Rule, Phase 2 Final-State Authorization Gate; (4) scrub all unauthorized `host.toml` `granted-projects` `env_var`s while preserving caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`), overlay authorized host vars/flags, and call `os.execve`.
- **Rationale**: Zero secrets in shim files, immediate config reflection without re-exporting, zero stdout pollution for Pi `--mode rpc` handshakes, zero ambient secret leaks on probes or reused `codex app-server`.
- **Alternatives considered**: Baking resolved flags/env into shims at export time — rejected because it risks stale grants, secret leakage, and broken dynamic worktree resolution.

### Decision 5: Pure-Python Byte-Preserving JSON Span Editor & Capability-Gated Native Writes
- **Decision**: Implement a small recursive-descent strict RFC 8259 JSON tokenizer/span parser in `src/sheba/jsonedit.py` that rejects JSONC comments, trailing commas, duplicate object keys, and non-object roots (`exit 4`), and replaces only the exact byte ranges of authorized JSON Pointer targets while leaving all unrelated formatting, CRLF/LF line endings, Unicode escapes, and unknown nested keys untouched byte-for-byte.
  - Pair with the native credential-reference projection guard (`$VAR` / `${VAR}` allowlist check before diff or write), 11-state `(B, C, D)` decision table, single `state.lock` + `v1/ledger.json`, 4-step staging + `pending` intent, and 3-rule `sheba recover`.
  - Admit shared native writes strictly per `host@version x target` when both version-level `L2` write-window proof AND per-operation window verification pass; keep unverified targets read-only so `v0.1` launch delivery is never stalled.
- **Rationale**: Zero third-party dependencies, 100% deterministic byte preservation, complete drift & crash safety.
- **Alternatives considered**: `json.loads` + `json.dumps` round-trip — rejected because it reformats user files and corrupts hand-edited layout/comments.

### Decision 6: Dual-Layer Zero-Secret-Open Verification (`L1`)
- **Decision**: Verify `open() == 0` on synthetic canary credential/session paths (`auth.json`, `sessions/`) via two independent layers in `tests/test_secret_boundary.py`:
  1. In-process Python `sys.addaudithook` monitoring `open`, `os.open`, `os.scandir`, `os.listdir`, `pathlib` reads (plus a positive-control test proving the hook catches an intentional canary open).
  2. External `strace -f -e trace=file,openat,openat2,execve` tracing the real CLI subprocess up to the successful `execve` syscall handing off to the native host binary (plus a positive-control subprocess confirming `strace` catches an intentional canary open). If `strace` is unavailable on a host, mark the OS-tracer check `BLOCKED` and keep capability state `unverified` (never `PASS`).
- **Rationale**: Catches both Python-level opens and C-extension/subprocess opens while respecting the exact `execve` ownership handoff boundary.
