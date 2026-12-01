# Quickstart Validation Guide: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **CLI Contract**: [cli-contract.md](contracts/cli-contract.md) · **Config Schemas**: [config-schema.md](contracts/config-schema.md)

## 1. Prerequisites

- Python `3.12+` managed by `uv` (`uv sync --frozen --dev`; offline runs require a pre-populated local `uv` wheel/package cache).
- Git `2.45+` (verified locally with `git 2.50.0`).
- OS syscall tracer `strace` (verified locally `5.18`) for `L1` dual-layer zero-secret-open auditing (missing `strace` logs `BLOCKED` / `unverified` and leaves the `v0.1` release gate unmet).
- Isolated pinned `codex` (verified locally `0.172.0`) and `pi` (`SHEBA_TEST_PI_BIN`) binaries for `L2` release-gate verification (zero real `$HOME` or real credentials; missing either host binary logs `BLOCKED` / `unverified` and leaves the `v0.1` release gate unmet).

## 2. Offline Quality, Packaging & `L0`/`L1` Verification

```sh
# Format, lint, and repository guardrails
uv run --frozen --offline ruff format --check .
uv run --frozen --offline ruff check .
PYTHONWARNINGS=error uv run --no-project --locked --no-build --script .github/scripts/verify_repo.py

# Prebuilt wheel build & offline install verification (no-sudo, --no-build)
uv build --wheel --out-dir dist
uv venv --seed /tmp/sheba-wheel-check
uv pip install --python /tmp/sheba-wheel-check/bin/python --offline --no-build --no-deps dist/sheba-*.whl
/tmp/sheba-wheel-check/bin/sheba --help

# Required v0.1 offline L0/L1 suites
uv run --frozen --offline pytest -q \
  tests/test_config_visibility.py \
  tests/test_shims.py \
  tests/test_secret_boundary.py

# Capability-gated native sync & 4-boundary recovery L0/L1 suite
uv run --frozen --offline pytest -q tests/test_sync_recover.py
```

**Expected outcomes**:
- `test_config_visibility.py`: 3-layer merge (`caller-wins` vs. `profile-wins`), provenance, `project-opt-in`, `tomledit.py` comment/CRLF-preserving `grant`/`grant --revoke`, copied main clone re-grant allocating a new `clone_id` without clobbering original clone's grant/overrides, linked-worktree sharing vs. copied-linked-worktree `exit 4`, `grant --revoke` idempotency, privilege escalation `exit 2`, missing logical ID `exit 3`, final `--cwd`/`-C` authorization all `PASS`.
- `test_shims.py`: All 4 reserved names + profile `shim_name` collision `exit 2`, `--dry-run` zero dir/lock/shim/manifest writes, marker + SHA-256 digest protection on refresh/`--prune` `exit 4`, single-quote safe `shlex.quote`, standalone probes (`--version`, `-V`, `--help`, `-h`) minimal-env (`LC_ALL=C`) vs. mixed-args non-probe, Pi `PI_OFFLINE=1` + `--mode rpc` + extension args + `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` + zero stdout, normal-launch private provider/MCP `env_var` scrubbing (unauthorized wins on duplicate name), `sheba-codex app-server` full private scrubbing, `codex-corp` fail-closed `exit 4` on `app-server`/`daemon`/`remote-control`/`exec-server`/`--remote`/unverified standalone vs. `--no-daemon` injection on verified bare `codex`, and recursion loop `exit 2` all `PASS`.
- `test_secret_boundary.py`: In-process Python audit hook inside real CLI subprocess + `strace` with positive controls proves `open() == 0` on canary `auth.json` and `sessions/` (bounded up to target `execve` for `_launch`) AND zero canary leakage in `stdout`, `stderr`, JSON, or shims across all `v0.1` commands; `0644 host.toml` rejected `exit 2`; zero lock files on `check`/`doctor`; safe data-file opens reject symlinks/hardlinks/`..`/non-regular files.
- `test_sync_recover.py`: Pre-diff credential-ref guard on both Target A and unverified Target B (raw plaintext -> `exit 4`, zero diff); unverified Target B with valid credential refs and private `D` still outputs redacted diff + native guidance (`exit 4`, zero writes); shared/Git file private write fence blocking `granted-projects` on admitted `create` and `update`; Target A admission never vouching for Target B; all 11 `(B, C, D)` rows; byte-preserving JSON edits; multi-instance endpoint block; non-TTY `noop` (`C == B == D`) `exit 0` without `--yes` vs. non-TTY planned writes `exit 4`; in-lock re-read aborts on BOTH `sync` and `recover` (including grant or affected `models.json` changes during `recover` -> `exit 4`, preserving `pending` & old `B`); ledger-only `claim`/`claim --accept-current`/`release`; inode-replacement invalidation vs. corrupt ledger `exit 6`; all 4 crash boundaries (1 & 4 no-ops; 2 Rule 1; 3 Rule 2 & Rule 3 preserving disk, old `B`, and `pending`); zero `.bak.*` litter all `PASS`.

## 3. Isolated Real-Host Release-Gate Verification (`L2`, Zero Real Credentials)

```sh
# Required v0.1 L2 launch & plugin enable/disable suites (isolated HOME/XDG, zero real credentials)
uv run --frozen --offline pytest -q \
  tests/test_host_evidence.py::test_pi_v01_launch \
  tests/test_host_evidence.py::test_codex_v01_launch

# Per-target L2 write-window suite (run each declared write target's own node ID; never cross-vouch)
uv run --frozen --offline pytest -q \
  tests/test_host_evidence.py::test_pi_settings_write_window
```

- `test_pi_v01_launch`: Uses local fixture extension registering a unique command, verifying via inference-free `--mode rpc` (`get_state` for effective model/provider, `get_commands` for plugin enabled vs. disabled via `--no-extensions` + explicit `-e` while preserving sibling extensions, caller RPC/extension args, `PI_OFFLINE=1`, `T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, and zero extra stdout).
- `test_codex_v01_launch`:
  1. Verifies plugin enable & disable against a local fixture marketplace plugin toggling `[plugins."id@marketplace"].enabled` (observing both plugin state and a plugin-provided capability — NOT `--enable`/`--disable` feature flags).
  2. Starts ONE live `sheba-codex app-server --stdio` subprocess from authorized clone A (isolated `HOME`/`XDG`, synthetic private `env_var` in parent env, network blocked), completes JSON-RPC `initialize`/`initialized`, sends `thread/start(cwd=A)` then `thread/start(cwd=B)` (no model override, no `turn/start`), asserts identical PID, distinct thread IDs, accurate `cwd` and expected `public` `(provider, model)` on both threads, checks `config/read` + local plugin/skill listing per `cwd` (`public` visible, `private` invisible on both A and B), and independently verifies the live subprocess env omits the stripped private `env_var`.
  3. Verifies private-profile (`granted-projects`) Codex admission at `L2`: confirms `codex-corp` fails closed (`exit 4`) on `app-server` and `--remote`, and on bare `codex` enforces verified standalone `--no-daemon` isolation (or fails closed `exit 4` when standalone isolation is unverified), never attaching to a shared background server.
- Missing `pi` or `codex` binary logs `BLOCKED` and keeps that host's `L2` capability `unverified` (release gate unmet).

## 4. Reproducible Day-1 Walkthrough (Isolated Temporary Workspace)

```sh
tmp=$(mktemp -d)
export HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/cfg" XDG_DATA_HOME="$tmp/data" XDG_STATE_HOME="$tmp/state"
mkdir -p "$HOME" "$tmp/repo" && git -C "$tmp/repo" init -q

# 1. Zero-config read-only inspection (zero writes, zero lock files)
sheba check --cwd "$tmp/repo" --json
sheba doctor --cwd "$tmp/repo" --json

# 2. Minimal public init + idempotent preservation check
sheba init --cwd "$tmp/repo"
cp "$tmp/repo/sheba.toml" "$tmp/sheba.toml.before"
sheba init --cwd "$tmp/repo"
cmp -s "$tmp/sheba.toml.before" "$tmp/repo/sheba.toml"

# 3. Preview (zero writes) and export shims with copy-ready expanded absolute paths
sheba export-bin --dry-run --json
sheba export-bin --json
sheba check --cwd "$tmp/repo" --host pi --entry t3:sheba-pi --json
```
