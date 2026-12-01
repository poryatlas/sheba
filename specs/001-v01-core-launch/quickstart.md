# Quickstart Validation Guide: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **CLI Contract**: [cli-contract.md](contracts/cli-contract.md) · **Config Schemas**: [config-schema.md](contracts/config-schema.md)

## 1. Prerequisites

- Python `3.12+` managed by `uv` (`uv sync --frozen --dev`).
- Git `2.45+` (verified locally with `git 2.50.0`).
- Optional OS tracer `strace` (for `L1` syscall-level zero-secret-open verification; missing `strace` logs `BLOCKED` and keeps capability `unverified`).
- Optional isolated native hosts (`codex` / `pi`) for `L2` evidence suites (never using real user `$HOME` or real credentials).

## 2. Offline Quality & Release-Gate Verification (`L0` + `L1`)

```sh
# Format, lint, and repository guardrails
uv run --frozen --offline ruff format --check .
uv run --frozen --offline ruff check .
PYTHONWARNINGS=error uv run --no-project --locked --no-build --script .github/scripts/verify_repo.py

# Required v0.1 offline L0/L1 release-gate suites
uv run --frozen --offline pytest -q \
  tests/test_config_visibility.py \
  tests/test_shims.py \
  tests/test_secret_boundary.py

# Capability-gated native sync & recovery L0/L1 suite
uv run --frozen --offline pytest -q tests/test_sync_recover.py
```

**Expected outcomes**:
- `test_config_visibility.py`: Three-layer merge, provenance, privilege-escalation exit `2`, linked-worktree grant sharing vs. copied main clone & copied linked worktree exit `4`, final `--cwd`/`-C` authorization all `PASS`.
- `test_shims.py`: Pre-write collision exit `2`, digest-protected refresh/`--prune` exit `4`, minimal-env (`LC_ALL=C`) `--version`/`--help` passthrough from ungranted dir, Pi `--mode rpc` + extension args + `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` + zero extra stdout, Codex `app-server` private env scrubbing + `public`-only sequential clone A/B + `codex-corp app-server` exit `4`, recursion loop exit `2` all `PASS`.
- `test_secret_boundary.py`: Dual-layer audit hook + `strace` positive control proves `open() == 0` on canary `auth.json` and `sessions/` across all commands (bounded up to `execve` for `_launch`), `0644 host.toml` rejected `exit 2`, zero lock files on `check`/`doctor`, symlink/hardlink/`..` rejected.
- `test_sync_recover.py`: 11-state `(B, C, D)` matrix, credential-reference guard, byte-preserving JSON edits, multi-instance endpoint block, in-lock re-read abort, ledger-only `claim`/`release`, inode-replacement invalidation, 4-boundary crash + 3-rule `recover`, zero `.bak.*` litter all `PASS`.

## 3. Isolated Real-Host Verification (`L2`, Zero Real Credentials)

```sh
# Required v0.1 L2 launch & plugin-toggle suites (isolated HOME/XDG, zero real credentials)
uv run --frozen --offline pytest -q \
  tests/test_host_evidence.py::test_pi_v01_launch \
  tests/test_host_evidence.py::test_codex_v01_launch

# Per-target L2 write-window suite (run only for targets advertising native-file writes)
uv run --frozen --offline pytest -q \
  tests/test_host_evidence.py::test_<host>_<target>_write_window
```

- Missing `pi` or `codex` binary MUST log `BLOCKED` and leave that host's `L2` capability `unverified` (never `PASS`).
- `test_codex_v01_launch` verifies isolated `codex-cli` startup config (`--print-startup-config` / launch args), plugin/feature toggle, and sequential clone A/B `public`-only behavior without network inference.

## 4. Day-1 User Walkthrough (End-to-End Smoke in Temp Workspace)

```sh
# Inside a fresh isolated Git repo with temporary HOME/XDG
sheba check --json                 # exit 0, zero writes, zero lock files, next_action present
sheba doctor --json                # identical read model
sheba init                         # creates minimal public sheba.toml; second run preserves bytes
sheba export-bin --dry-run         # previews default shims
sheba export-bin                   # writes shims + prints expanded absolute paths for T3 Code
sheba check --host pi --entry t3:sheba-pi --json
```
