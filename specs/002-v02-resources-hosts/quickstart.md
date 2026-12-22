# Quickstart & Validation Guide: Sheba v0.2 Unified Resources, `dsh` & `agy` Hosts, and Workflow Skills

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **Data Model**: [data-model.md](data-model.md) · **Contracts**: [config-schema.md](contracts/config-schema.md) · [cli-contract.md](contracts/cli-contract.md)

This guide records the original `v0.2` offline validation scenarios. Its version-specific commands and results refer to the historical pins. See the [current pins and release gate](../../ROADMAP.md#v02--unified-skill--mcp--rule-dsh--agy--bundled-workflow-skills).

---

## 1. Prerequisites & Repo Hygiene Gate

- Python `3.12+` managed by `uv` (`uv run --frozen --offline`)
- `git` (`2.30+`) and `strace` (for `L1` OS-level zero-secret-open verification; missing `strace` logs `BLOCKED` and keeps OS-tracer coverage `unverified`)
- Historical native binaries used by the original `L2` matrix:
  - `SHEBA_TEST_PI_BIN` (+ `SHEBA_TEST_PI_EXPECTED_VERSION=0.85.1` or `SHEBA_TEST_PI_EXPECTED_SHA256`; legacy `SHEBA_TEST_PI_SHA256` fallback supported)
  - `SHEBA_TEST_CODEX_BIN` (+ `SHEBA_TEST_CODEX_EXPECTED_VERSION=0.174.0` or `SHEBA_TEST_CODEX_EXPECTED_SHA256`; optional legacy `v0.1` regression pin via `SHEBA_TEST_CODEX_V01_BIN` + `SHEBA_TEST_CODEX_V01_EXPECTED_VERSION=0.172.0` / `SHEBA_TEST_CODEX_V01_EXPECTED_SHA256`)
  - `SHEBA_TEST_AGY_BIN` (+ `SHEBA_TEST_AGY_EXPECTED_VERSION=1.5.25` or `SHEBA_TEST_AGY_EXPECTED_SHA256`)
  - `SHEBA_TEST_DSH_BIN` (+ `SHEBA_TEST_DSH_EXPECTED_VERSION` or `SHEBA_TEST_DSH_EXPECTED_SHA256` — note: third-party wrappers like `agentcfg` `dsh` fail compatibility verification and leave `dsh` `BLOCKED`/`unverified`)

```sh
# Repository hygiene, lint & format (merge gate — matches CI --locked invocation)
uv run --offline --no-project --locked --no-build --script .github/scripts/verify_repo.py
git diff --check
uv run --frozen --offline ruff format --check
uv run --frozen --offline ruff check
```

---

## 2. Offline `L0` / `L1` Core Suites & Wheel Packaging Check

```sh
# Planned v0.2 exit-gate pytest suites (ROADMAP.md)
uv run --frozen --offline pytest -q \
  tests/test_config_visibility.py \
  tests/test_shims.py \
  tests/test_resources.py \
  tests/test_sync_recover.py \
  tests/test_secret_boundary.py \
  tests/test_host_evidence.py
```

**Offline Wheel Build & Bundled `skills/` Verification (Outside Checkout)**:
```sh
TMP_WHEEL_TEST=$(mktemp -d)
uv build --offline --wheel --out-dir "$TMP_WHEEL_TEST/dist"
uv venv "$TMP_WHEEL_TEST/venv"
# Pass --link-mode copy with uv so packaged bundled skills remain single-link regular files
# (st_nlink == 1; standard `pip install` copies by default, whereas uv hardlinks same-FS cache entries).
uv pip install --python "$TMP_WHEEL_TEST/venv/bin/python" --offline --no-build --link-mode copy "$TMP_WHEEL_TEST"/dist/sheba-*.whl

# Run from an unrelated empty directory with isolated XDG/HOME (zero writes, zero cwd discovery)
mkdir -p "$TMP_WHEEL_TEST/empty_cwd"
(
  cd "$TMP_WHEEL_TEST/empty_cwd"
  HOME="$TMP_WHEEL_TEST/home" \
  XDG_CONFIG_HOME="$TMP_WHEEL_TEST/xdg_cfg" \
  XDG_STATE_HOME="$TMP_WHEEL_TEST/xdg_state" \
  XDG_DATA_HOME="$TMP_WHEEL_TEST/xdg_data" \
  "$TMP_WHEEL_TEST/venv/bin/sheba" check --host codex --json
)
```
**Expected outcomes**:
- `resources.catalog` lists `multi-model-collab`, `adversarial-review`, and `ai-diff-review` (`source_layer: "bundled"`, `visibility: "public"`, `enabled_by_default: false`, `active: false`, non-zero `skill_index_bytes` / `skill_body_bytes`, preserved `LICENSE` entries).
- `resources.effective_footprint` reports `rule_bytes: 0`, `skill_index_bytes: 0`, `skill_body_bytes: 0`, `mcp_schema_bytes: "unknown"` (zero fabricated tokens/billing).
- `$TMP_WHEEL_TEST/xdg_state` and `$TMP_WHEEL_TEST/xdg_cfg` remain untouched (zero writes, zero `state.lock`, zero `.pyc` bytecode writes).

---

## 3. End-to-End Scenario A: Multi-Worktree Isolation, Narrowed-Grant Aggregate Cleanup & Full Revocation

Proves [FR-001](spec.md), [FR-002](spec.md), [FR-004](spec.md), [FR-005](spec.md), and [SC-001](spec.md) inside an isolated temp sandbox (`HOME`/`XDG_*` pointing to `$TMP`). For offline `L1` validation (used by `T051`), run this scenario through `tests/conftest.py`'s hermetic sandbox fixture (binding the fake Codex binary + test-only Codex capability injection fixture so production adapter defaults remain strictly fail-closed `UNVERIFIED`, while real pinned Codex `0.174.0` execution stays in Section 6 `L2` `tests/test_host_evidence.py`):

1. **Setup**:
   - Create Git repo A (`repoA`), a registered linked worktree (`git worktree add ../wtA2`), and an unrelated repo B (`repoB`).
   - Bind `[hosts.codex].binary` to the hermetic fake Codex binary from `tests/conftest.py` (with the test-only Codex capability fixture enabled for the fake binary's `(version, entry_mode)` and MCP transport).
   - Configure `0600` `host.toml` (substituting the expanded absolute sandbox path — e.g. `/tmp/sheba-l1-sandbox/...` — before TOML serialization, never writing literal `$TMP` into TOML paths since `safeio.reject_path_interpolation` rejects `$VAR` with `exit 2`) with:
     - Private skill `[skills.corp-runbook]` (`path = "<abs_tmp>/private-skills/corp-runbook"`, `visibility = "granted-projects"`)
     - Private MCP `[mcps.corp-tickets]` (`transport = "stdio"`, `command = "<abs_tmp>/bin/fake-mcp-server"`, `env_ref = "corp_jira"`, `visibility = "granted-projects"`) + `[mcp_env.corp_jira]` (`env_var = "CORP_JIRA_TOKEN"`)
     - Private rule `[rules.corp-security]` (`text = "Do not leak internal ticket IDs."`, `visibility = "granted-projects"`)
     - Two profiles with explicit `shim_name`: `codex-work-a` (`host = "codex"`, `shim_name = "codex-work-a"`, `skills = ["corp-runbook"]`, `mcps = ["corp-tickets"]`, `rules = ["corp-security"]`) and `codex-work-b` (`host = "codex"`, `shim_name = "codex-work-b"`, `skills = ["corp-runbook"]` only).
   - Run `sheba export-bin --bin-dir "$TMP/bin"` and set synthetic `CORP_JIRA_TOKEN="dummy-token-for-l1-test"` in the test environment.
2. **Grant & Overlapping Multi-Worktree Launches Without `sync`**:
   - Run `sheba grant --cwd repoA --scope skill:corp-runbook mcp:corp-tickets mcp_env:corp_jira rule:corp-security`.
   - Launch `"$TMP/bin/codex-work-a"` in `repoA` and, once its `_launch` handoff completes (releasing `O_CLOEXEC` `state.lock`), launch `"$TMP/bin/codex-work-b"` in `wtA2` while the first host process stays alive (no prior `sheba sync` required; separately test simultaneous lock contention exits `4`). Also verify two overlapping live launches of the **same** profile with different selections preserve both generations without prematurely deleting the earlier live generation.
   - **Verify**:
     - Both succeed and materialize distinct isolated generations under `$XDG_STATE_HOME/sheba/projected/g-<hash>/...` tracked in `0600` `v1/projections.json`.
     - `wtA2` does NOT clobber `repoA`'s generation, and `wtA2` discovers only `corp-runbook` (not `corp-tickets` or `corp-security`).
     - Zero private bytes appear in `repoA/AGENTS.md`, `wtA2/AGENTS.md`, or any shared host config file.
     - Launching `"$TMP/bin/codex-work-a"` in ungranted `repoB` fails closed (`exit 4`) with zero `os.execve` handoff; separately launching permitted `"$TMP/bin/sheba-codex"` (`public`) in `repoB` succeeds while stripping `CORP_JIRA_TOKEN` from the observed child environment and exposing zero private resources.
3. **Narrow Grant by Withdrawing ONLY `mcp_env:corp_jira` (Writer-Isolation Fail-Closed Retirement + Verified Read-Only In-Place Narrowing)**:
   - Run `sheba grant --cwd repoA --scope skill:corp-runbook mcp:corp-tickets rule:corp-security` (dropping `mcp_env:corp_jira`).
   - **Verify immediately before any `sync` or next launch**:
     - Because Codex uses a host-writable disposable `CODEX_HOME` (`host_writable_native: true`, where an already-running Codex process retains the `native/` pathname), `repoA`'s mixed Codex generation (`{corp-runbook, corp-tickets, corp-security}`) **fails closed to full retirement** inside `state.lock` (`removed_generations == 1`, `rewritten_generations == 0`, deleting the entire generation including any host-created `native/sessions/` via unlink-only `safeio.safe_remove_owned_projection_tree` with zero regular-file opens, restoring `<profile_key>/` to `0o500`, completing a clean post-`0o500` whole-directory profile-seal sweep, and recording `rel_gen_dir` in `ProjectionIndex.retired_writable_generations`) rather than reusing `native/` in place — so a synchronized late non-root Codex direct `open("$CODEX_HOME/sessions/late.jsonl", O_CREAT)` fails with kernel **`ENOENT`** (missing retired `<gen>`), `mkdir -p "$CODEX_HOME/sessions"` fails with kernel **`EACCES`** (blocked by `0o500` `<profile_key>/`), `<gen>` stays absent, and even if a later same-profile operation momentarily unlocks `<profile_key>/` to `0o700` (or an interrupted retirement crashes before `0o500` reseal under ordinary `umask 022`), the complete post-`0o500` profile-seal sweep recognizes and cleans up any recreated path cleanly without ever bricking subsequent reconciliation.
     - `wtA2`'s unaffected Codex generation (`{corp-runbook}` only, whose scopes all remain valid) stays **live and untouched**.
     - Next launch of `codex-work-a` in `repoA` fails closed (`exit 4`, missing `mcp_env:corp_jira`) with zero `os.execve` handoff; separately, a permitted launch of `codex-work-b` in `wtA2` (or a permitted profile/launch with `{corp-runbook, corp-security}` in `repoA`) succeeds and materializes a clean generation containing ONLY the surviving authorized items while stripping `CORP_JIRA_TOKEN` from the observed child environment.
     - Separately, exercise **in-place monotonic narrowing (`state = "narrowing"`)** on a verified state-separated read-only discovery adapter (`host_writable_native: false`, materialized `0o500`/`0o400`, e.g., Pi `--skill` / `--append-system-prompt` or an isolated state-separated mixed fixture): verify write-ahead `pending_narrow` -> pre-locked `0o500`/`0o400` `native.narrowing/` rebuild -> swap -> withdrawn `items/<key>/` removal via `safeio.safe_remove_owned_projection_subtree` -> `live` commit, confirm a synchronized active-host write attempt after Step B swap and after Step D fails closed (`EACCES`), and confirm fault-injected replay preserves surviving items while completing withdrawal.
4. **Full Revoke & Manual Edit + `sync` Cleanup**:
   - Run `sheba grant --revoke --cwd repoA` -> verify ALL `g-` generations for `repoA` across `repoA` and `wtA2` are removed inside `state.lock`, `[clone_identities]` is retained, and subsequent `check` / `_launch` in `repoA`, `wtA2`, and `repoB` observe zero stale private projections.
   - Re-grant, re-project, then manually delete `[grants."<clone_id>"]` from `host.toml` (simulating manual edit) -> verify the very next `_launch` fails closed (`exit 4`) immediately AND `sheba sync --cwd repoA` prunes all stale `g-` projections inside `state.lock` even when zero shared native write targets are admitted.

---

## 4. End-to-End Scenario B: Safe Skill Collection, Shared-Target Fence & `unmet` Runtime Gate

1. **Unsafe Skill Fixtures** ([FR-003](spec.md), [SC-003](spec.md)):
   - Point `[skills.bad-*]` at directories containing (a) a symlink, (b) a hardlink (`st_nlink > 1`), (c) an in-package hidden dot-entry (`.env` / `.git`), (d) a `..` escape, (e) a size/file-count/visited-entry/depth bound violation (`> 4 MiB` file, `> 16 MiB` package, `> 256` regular files, `> 512` total visited entries including wide shallow empty sibling directories, or depth `> 16`), or (f) an unclosed `---` frontmatter block in `SKILL.md` -> every fixture fails closed (`exit 2`) before writing any projection file.
   - Verify a valid skill containing `SKILL.md` (LF/CRLF/multibyte UTF-8), an executable helper script (`0755`), and `LICENSE` preserves exact bytes, `LICENSE`, and owner-only executable mode (`0o600 | exec_bits` -> `0700`/`0600` inside `0700` dirs when `host_writable_native == True`; read-only `0o400 | exec_bits` -> `0500`/`0400` inside `0500` dirs when `host_writable_native == False`) while charging only `SKILL.md` to `skill_index_bytes` / `skill_body_bytes`.
2. **Shared-Target Publication Fence & Preview Order** ([FR-004](spec.md)):
   - Attempt to publish a repo-local skill/rule, a `project-opt-in` resource, or a `granted-projects` resource to `[hosts.<h>.shared_resources.<target>]` -> fails closed (`exit 4`) with zero diff and zero native writes.
   - Configure a trusted Global `public` resource for an unadmitted logical target -> `sheba sync` emits a read-only redacted diff + native command guidance and exits `4` with zero native writes (while still running Step 0 projection pruning and reporting `projections_reconciled` in JSON).
   - Confirm an enabled `public` resource with no `shared_resources` entry uses launch-time projection only (zero shared host mutations).
3. **Empirically `unmet` & `unverified` Capability Gates** ([FR-007](spec.md), [SC-004](spec.md)):
   - Offline (`L0`/`L1`): With an injected `CapabilityState.UNMET` adapter capability, enable a `public` MCP resource eligible on the host and run `_launch` -> fails closed (`exit 5`) before handoff, clearly identifying the host and unsupported MCP ID; with `CapabilityState.UNVERIFIED`, fails closed (`exit 4`) rather than silently dropping the resource; set `hosts = ["codex", "agy"]` to exclude that host -> launches cleanly without error.
   - Pinned `L2` (`Pi 0.85.1`): Once affirmative pinned non-support evidence records `pi@0.85.1 x mcp` as `PASS`/`unmet`, confirm `sheba-pi` enforces the same `exit 5` gate (and skips cleanly when `hosts` excludes `pi`); when `SHEBA_TEST_PI_BIN` is absent, keep `pi@0.85.1 x mcp` `BLOCKED`/`unverified`.

---

## 5. End-to-End Scenario C: Onboarding & Editing CLI (`import`, `model set`, `completion`)

1. **`sheba import --dry-run`** ([FR-008](spec.md), [SC-005](spec.md)):
   - Run `sheba import` (without `--dry-run`) -> exits `2` with zero reads/writes.
   - Run `sheba import --dry-run --json` against isolated native configs + canary `auth.json` + inline secret string + one malformed host config -> emits sanitized Global/Machine TOML proposals for healthy hosts, redacts inline secrets into safe placeholder env vars, emits redacted diagnostics for the malformed host (`complete: false`, exit `2`), performs zero writes/locks, and records `open() == 0` on `auth.json` / `sessions/` under dual-layer `L1` audit.
2. **`sheba model set --scope project`** ([FR-009](spec.md), [SC-005](spec.md)):
   - Unauthorized private model in ungranted worktree (even when shadowed by a profile) -> exits `4` with **zero mutation** to `<worktree>/sheba.toml`.
   - Valid model with `--host` omitted -> updates top-level `default_model` only (preserving comments & formatting), returning `saved_declaration` (`key: "default_model"`), `effective_next_launch` (with exact `source_field`), and `shadowed: true` when `[hosts.<h>].default_model`, a clone override, or an active profile wins.
   - Valid model with `--host codex` -> updates `[hosts.codex].default_model`; repeat identical call is a byte-for-byte no-op (`status: "unchanged"`).
3. **`sheba completion`** ([FR-010](spec.md), [SC-005](spec.md)):
   - Run `sheba completion zsh`, `bash`, and `fish` under `strace` + Python audit hook -> exits `0`, emits deterministic public-only completion scripts (no `_launch`, no private IDs), performs zero writes/locks, and opens zero user config/state/credential files. Unsupported shell (`sheba completion tcsh`) exits `2`.

---

## 6. Isolated `L2` Four-Host Resource Matrix Verification

```sh
# Example pinned L2 invocation (supply only the unmodified pinned binaries present on this workstation)
SHEBA_TEST_PI_BIN="$HOME/.nvm/versions/node/v24.14.0/bin/pi" \
SHEBA_TEST_PI_EXPECTED_VERSION="0.85.1" \
SHEBA_TEST_CODEX_BIN="$HOME/.local/bin/codex" \
SHEBA_TEST_CODEX_EXPECTED_VERSION="0.174.0" \
SHEBA_TEST_AGY_BIN="$HOME/.local/bin/agy" \
SHEBA_TEST_AGY_EXPECTED_VERSION="1.5.25" \
uv run --frozen --offline pytest -q tests/test_host_evidence.py
```

**Honest Status Expectations**:
- Each of the 12 `host x resource` cells independently logs `entry_mode` (required `v0.2` release-gate modes per host: `Pi`: `standalone` + `rpc` parity; `Codex`: `standalone` + `app-server` parity; `AGY`: `acp` verified public-only daemon + `standalone` recorded honestly; `dsh`: `standalone` in `v0.2`, documenting any newly discovered `dsh` daemon mode in `evidence_notes` as out-of-scope / fail-closed `unverified` rather than expanding the closed 4-value `entry_mode` enum or authorizing `v0.2` projection), `projected`, `enumerated`, and `selected` alongside `ExecutionStatus` (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) and `CapabilityState` (`passed`/`failed`/`unmet`/`unverified`), with MCP-capable hosts independently verifying AND recording BOTH local nonce-bearing `stdio` AND local loopback `streamable-http` MCP fixtures (`mcp_transport` / `version_mcp_transport_capabilities`, ensuring `stdio` never vouches for `streamable-http` and that both transport verdicts appear in the release-gate ledger).
- When `SHEBA_TEST_PI_BIN` is supplied at pinned `0.85.1` and affirmative native non-support checks pass, `pi@0.85.1 x mcp` logs `PASS` / `unmet` (`unmet_reason: "missing_resource_surface"`), which does not block release under [SC-004](spec.md); when `SHEBA_TEST_PI_BIN` is absent, it logs `BLOCKED` / `unverified` (never `PASS`).
- While `SHEBA_TEST_DSH_BIN` is unset (or points to the incompatible `agentcfg` wrapper), `dsh` cells log `BLOCKED` / `unverified` — meaning the **`v0.2` release gate is NOT yet met** until a pinned unmodified `dsh` binary is supplied and passes isolated `L2`.
- Dual-layer zero-secret-open (`tests/test_secret_boundary.py`) MUST pass with verified positive controls across every `v0.2` command (`check`/`doctor`, `init`, `grant`, `export-bin`, `_launch` up to `execve`, `claim`/`release`/`sync`/`recover`, `import --dry-run`, `model set`, `completion`).
