# Quickstart Validation Guide: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **CLI Contract**: [cli-contract.md](contracts/cli-contract.md) · **Config Schemas**: [config-schema.md](contracts/config-schema.md)

## 1. Prerequisites

- Python `3.12+` managed by `uv` (`uv sync --frozen --dev`; offline runs require a pre-populated local `uv` wheel/package cache).
- Git `2.45+` (verified locally with `git 2.50.0`).
- OS syscall tracer `strace` (verified locally `5.18`) for `L1` dual-layer zero-secret-open auditing (missing `strace` logs `BLOCKED` / `unverified` and leaves the `v0.1` release gate unmet).
- Isolated pinned `codex` (verified locally `0.172.0`; optional `SHEBA_TEST_CODEX_EXPECTED_VERSION`) and `pi` (`SHEBA_TEST_PI_BIN` + `SHEBA_TEST_PI_EXPECTED_VERSION` or `SHEBA_TEST_PI_SHA256`) binaries for `L2` release-gate verification (zero real `$HOME` or real credentials; each `L2` test verifies the pinned version/digest and records observed `(host, version, binary_sha256)`; missing or unpinned host binaries log `BLOCKED` / `unverified` and leave the `v0.1` release gate unmet).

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
- `test_config_visibility.py`: 3-layer merge (`caller-wins` vs. `profile-wins`), provenance, 4-cell mixed `project-opt-in` + `granted-projects` conjunctive authorization (authorized-source opt-in propagating from `ModelBinding` to its `project-opt-in` `ProviderRoute` while bare-CLI-only selection exits `4`), typed partial grant scopes (`provider:`/`model:`/`plugin:`/`instance:`/`mcp_env:`), reserved env-var collision & `[hosts.codex.instances.public]` `exit 2`, `tomledit.py` comment/CRLF-preserving `grant`/`grant --revoke` (add/in-place update/remove), explicit `grant` state transitions including interrupted-initial-grant retry & deterministic `unchanged` vs. `updated` `--scope` replacement, retained non-authorizing `CloneIdentityRecord` preventing revoked-clone `cp -a` copies from hijacking `clone_overrides`, linked-worktree sharing vs. copied-linked-worktree `exit 4`, post-revoke denial (`exit 4`) on original & linked worktree + copied `--revoke` preserving original grant, `--evidence -` canonical `cwd` matching & all 4 `CapabilityState` outcomes (`passed`/`failed`/`unmet`/`unverified`) + separated `native_trust` & `host_managed_policy` + independent `config_observe_status`, privilege escalation `exit 2`, missing logical ID/`env_var` `exit 3`, final `--cwd`/`-C` authorization all `PASS`.
- `test_shims.py`: All 4 reserved names + profile `shim_name` collision `exit 2`, `--dry-run` (including `--dry-run --prune` read-only ownership conflict `exit 4`) zero dir/lock/shim/manifest writes, `state.lock`-serialized multi-`bin_dir` `v1/shims.json` merge & marker + SHA-256 protection on refresh/`--prune` `exit 4` (corrupt `v1/shims.json` `exit 6`), `shlex.quote` single-quote paths, full-manifest PATH recursion `exit 2` vs. missing host `exit 5`, standalone probes (`--version`, `-V`, `--help`, `-h`) minimal-env (`LC_ALL=C`) vs. mixed-args non-probe, ungranted strictly-`public` shim launch `exit 0`, Pi `(provider, model)` + `PI_OFFLINE=1` + `--mode rpc` + `-e` preservation + `--no-extensions`/explicit `-e` plugin toggle + `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` + zero extra stdout, pre-`execve` final-env disjointness assertion & post-scrub required `env_var` `exit 3` on duplicate-name scrubbing, Codex short/long alias normalization (`-p`/`--profile`, `-m`/`--model`, `-c`/`--config`, `-C`/`--cd`), `--oss`/`--local-provider` rejection `exit 2` & `--worktree` rejection `exit 4`, 3-category full-subcommand Codex backend isolation (verified bare `codex` `--no-daemon`, strictly `public`-only foreground `codex app-server` stripping ALL non-`public` `granted-projects` + `project-opt-in` `env_var`s and rejecting non-`public` profiles/items, and fail-closed `exit 4` for default & private launches on `app-server daemon *`/`app-server proxy`/`remote-control`/`exec-server *`/`--remote`/`--code-mode-host`/unknown/unverified-standalone backends), and complete SC-001 Day-1 walkthrough all `PASS`.
- `test_secret_boundary.py`: In-process Python audit hook inside real CLI subprocess + `strace` with positive controls proves `open() == 0` on canary `auth.json`, keychain, and `sessions/` (bounded up to target `execve` for `_launch`) AND zero canary leakage in `stdout`, `stderr`, JSON, or shims across ALL shipped `v0.1` CLI subcommands (full paths for `check`/`doctor`/`init`/`grant`/`export-bin`/`_launch`, plus safe read-only/refusal paths for `claim`/`release`/`sync`/`recover` whenever registered — keeping the release gate decoupled from US5 `L2` write admission); `0644 host.toml` rejected `exit 2`; zero lock files on `check`/`doctor`; safe data-file opens reject symlinks/hardlinks/`..`/non-regular files.
- `test_sync_recover.py`: Pre-diff credential-ref guard on both Target A and unverified Target B (raw plaintext -> `exit 4`, zero diff); managed-field expected `JsonValueType` validation rejecting valid-JSON wrong-type leaves on both `claim` and `sync` (`exit 4`, preserving disk & baseline) while allowing `release` on orphaned wrong-type/missing fields (`exit 0`, preserving disk); direct `sync` retry with pre-existing unresolved `pending` exiting `4` preserving existing `pending` & temp file; unverified Target B with valid credential refs and private `D` still outputs redacted diff + native guidance (`exit 4`, zero writes); shared/Git file private write fence blocking `granted-projects` on admitted `create` and `update`; Target A admission never vouching for Target B; all 11 `(B, C, D)` rows; byte-preserving JSON edits; multi-instance endpoint block; non-TTY `noop` (`C == B == D`) `exit 0` without `--yes` vs. non-TTY planned writes `exit 4`; `recover` no-`pending` read-only fast path (Boundaries 1 & 4 exiting `0` with zero writes and zero lock files even when write window is unavailable) and full-ledger-digest preflight-vs-in-lock snapshot comparison aborts on BOTH `sync` and `recover` (including sibling-target ledger mutation with unchanged `pending.txid`, concurrent `pending` clear/replacement, grant, or affected `models.json` changes during `recover` -> `exit 4`, preserving disk, ledger, and any active `pending`); ledger-only `claim`/`claim --accept-current`/`release`; inode-replacement invalidation vs. corrupt ledger `exit 6`; all 4 crash boundaries + 3-rule `recover`; full admitted-write dual-layer secret-boundary audit for `claim`/`release`/`sync`/`recover`; zero `.bak.*` litter all `PASS`.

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

- `test_pi_v01_launch`: Verifies `SHEBA_TEST_PI_BIN` against `SHEBA_TEST_PI_EXPECTED_VERSION` (or `SHEBA_TEST_PI_SHA256`) and logs observed `(host, version, binary_sha256)`. Uses local fixture extension registering a unique command, verifying via inference-free `--mode rpc` (`get_state` for expected resolved `(provider, model)`, `get_commands` for plugin enabled vs. disabled via `--no-extensions` + explicit `-e` while preserving sibling extensions, caller RPC/extension args, `PI_OFFLINE=1`, `T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, and zero extra stdout around native RPC JSON output).
- `test_codex_v01_launch`:
  1. Verifies pinned Codex version (`0.172.0` / `SHEBA_TEST_CODEX_EXPECTED_VERSION`) and logs observed `(host, version, binary_sha256)`; verifies plugin enable & disable against a local fixture marketplace plugin toggling `[plugins."id@marketplace"].enabled` (observing both plugin state and a plugin-provided capability — NOT `--enable`/`--disable` feature flags).
  2. Starts ONE live `sheba-codex app-server --stdio` subprocess from authorized clone A (isolated `HOME`/`XDG`, synthetic `granted-projects` AND `project-opt-in` `env_var`s in parent env, AND a `project-opt-in` plugin enabled only in clone A, network blocked), completes JSON-RPC `initialize`/`initialized`, sends `thread/start(cwd=A)` then `thread/start(cwd=B)` (no model override, no `turn/start`), asserts identical PID, distinct thread IDs, accurate `cwd` and expected `public` `(model_provider, model)` on both threads, checks `config/read` + local plugin/skill listing per `cwd` (`public` visible, `private` AND clone-A-only `project-opt-in` markers invisible on both A and B), and independently verifies the live subprocess env omits BOTH synthetic `granted-projects` AND `project-opt-in` `env_var`s while preserving unrelated T3 session vars.
  3. Launches default bare `sheba-codex` while an isolated background daemon is already running and verifies `--no-daemon` standalone isolation prevents attaching to the shared daemon; verifies attaching to existing/managed/remote/unverified backends (`--remote`, `app-server daemon start`, `app-server proxy`, `remote-control`, `exec-server`, `--worktree`, or unverified-standalone backend) fails closed (`exit 4`) even for default `sheba-codex`.
  4. Verifies non-`public` profile admission at `L2`: confirms `codex-corp` (`granted-projects`) and `project-opt-in`-only profiles fail closed (`exit 4`) on `app-server` and `--remote`, and `codex-corp` on bare `codex` enforces verified standalone `--no-daemon` isolation (or fails closed `exit 4` when unverified), never attaching to a shared background server.
- Missing or unpinned `pi` or `codex` binary logs `BLOCKED` and keeps that host's `L2` capability `unverified` (release gate unmet). Real regressions record `FAIL` / `failed`; empirically lacking an exclusive native write window records `unmet`.

## 4. Reproducible Day-1 Walkthrough (Isolated Temporary Workspace)

```sh
tmp=$(mktemp -d)
unset SHEBA_HOST_CONFIG SHEBA_GLOBAL_CONFIG SHEBA_GLOBAL_DIR SHEBA_SHIM_DEPTH PI_CODING_AGENT_DIR CODEX_HOME \
  GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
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
(cd "$tmp/repo" && sheba export-bin --dry-run --json)
(cd "$tmp/repo" && sheba export-bin --json)
sheba check --cwd "$tmp/repo" --host pi --entry t3:sheba-pi --json
```

## 5. Warm Latency Diagnostic Benchmark

Measure end-to-end launch-to-native-no-op latency (strict upper bound on pre-`execve` overhead) and read-only inspection latency on a local SSD in an isolated temporary Git repository containing 50 tracked files, 1 worktree, and a valid 3-layer config with `[hosts.pi] binary = "/bin/true"`:
- Run **2 warm-up invocations** followed by **10 timed invocations** each for `sheba _launch --host pi --` (handing off to native `/bin/true`) and `sheba check --cwd <repo> --json`.
- Record the **median (p50)** wall-clock duration for both commands (target budgets: `_launch` -> `/bin/true` end-to-end median `< 50 ms`; `check --json` median `< 150 ms`).
