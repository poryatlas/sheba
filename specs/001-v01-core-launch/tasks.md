# Tasks: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Input**: Design documents from `specs/001-v01-core-launch/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [config-schema.md](contracts/config-schema.md), [cli-contract.md](contracts/cli-contract.md), [quickstart.md](quickstart.md)

**Tests**: Included explicitly and ordered **tests-first** inside each user story because [ROADMAP.md](../../ROADMAP.md), [spec.md](spec.md), and [quickstart.md](quickstart.md) mandate `L0`/`L1`/`L2` exit-gate suites (`tests/test_config_visibility.py`, `tests/test_shims.py`, `tests/test_secret_boundary.py`, `tests/test_sync_recover.py`, `tests/test_host_evidence.py`).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks in the same wave)
- **[Story]**: User story label (`[US1]`–`[US5]`) for user story phases only (omitted in Setup, Foundational, and Polish phases)
- Every task includes exact file path(s) and cites canonical field constraints via [data-model.md](data-model.md) (`Entity.field`)

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Initialize Python 3.12+ stdlib-first package layout, pinned offline lockfile, linter/formatter config, and hermetic test harness.

- [ ] T001 Create package skeleton (`src/sheba/__init__.py`, `src/sheba/__main__.py`, `src/sheba/hosts/__init__.py`) and `pyproject.toml` (Python `>=3.12`, zero runtime dependencies, `sheba` console script entrypoint, `ruff` & `pytest` dev dependencies) at repository root
- [ ] T002 Generate pinned `uv.lock` via `uv lock` and verify offline dev environment reproducibility via `uv sync --frozen --offline --dev` at repository root (`uv.lock`)
- [ ] T003 [P] Create shared hermetic test harness (isolated `HOME`/`XDG`, temporary Git repos & registered linked worktrees, fake host binaries, synthetic canary `auth.json`/keychain/`sessions/` files, reusable dual-layer CLI subprocess audit hook + `strace` assertion helper, local Pi fixture extension registering a unique RPC command, and local Codex fixture marketplace plugin providing an observable capability) in `tests/conftest.py`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core types, safe local data-file I/O primitives, host adapter protocol/capabilities, and copy-safe Git clone/worktree identity required by all user stories.

**⚠️ CRITICAL**: Complete Phase 2 before starting any user story phase.

- [ ] T004 Implement core enumerations (`ExitCode`, `Visibility`, `SourceLayer`, `HostId`, `ExecutionStatus`, `CapabilityState`, `ArgPrecedence`, `TargetPurpose`, `JsonValueType`, `FieldDecisionState`), redacted error hierarchy, and canonical dataclasses per [data-model.md](data-model.md) in `src/sheba/types.py`
- [ ] T005 [P] Implement safe local data-file I/O primitives (`dir_fd`, `O_NOFOLLOW`, `O_CLOEXEC`, `lstat`/`fstat`, `uid == euid` + `0600`/`0700` checks, regular-file & `st_nlink == 1` enforcement across all authorized local data-file opens including configs, state, native mixed configs, and read-only trust/managed-policy files, redacted `PathError`, same-dir atomic `.sheba-tmp-*` + `fsync` + `os.replace`, and non-blocking `fcntl.flock` with `LockBusy`/`Conflict`) in `src/sheba/safeio.py`
- [ ] T006 [P] Define `HostAdapter` protocol, adapter-declared native auth-field declarations, adapter registry, and capability dataclasses validating `WriteTargetAdmission.target_relpath`, `WriteTargetAdmission.purpose`, `WriteTargetAdmission.version_write_window_state`, `WriteTargetAdmission.real_state_changing_write_state`, `WriteTargetAdmission.admitted`, `HostAdapterCapability.host`, `HostAdapterCapability.pinned_version`, `HostAdapterCapability.subcommand_matrix`, `HostAdapterCapability.launch_projection_state`, `HostAdapterCapability.plugin_toggle_state`, `HostAdapterCapability.config_observe_state`, and `HostAdapterCapability.write_targets` per [data-model.md](data-model.md) in `src/sheba/hosts/base.py` and `src/sheba/hosts/__init__.py`
- [ ] T007 Implement Git `common-dir` resolution, reverse `gitdir` back-pointer verification, and non-clobbering `<common-dir>/sheba-clone-id` allocation (using `src/sheba/safeio.py`; allocating a new clone ID when re-granting a `cp -a` copied main clone whose existing ID is bound elsewhere in `host.toml`, while rejecting copied linked worktrees with `exit 4`) populating `WorktreeIdentity.worktree_root`, `WorktreeIdentity.is_linked_worktree`, `WorktreeIdentity.common_dir_realpath`, `WorktreeIdentity.common_dir_dev`, `WorktreeIdentity.common_dir_ino`, and `WorktreeIdentity.reverse_gitdir_valid` per [data-model.md](data-model.md) in `src/sheba/git_identity.py`

**Checkpoint**: Foundation ready — user stories can now proceed in priority order.

---

## Phase 3: User Story 1 - Zero-Config Inspection, Readiness & Minimal Scaffolding (Priority: P1) 🎯 MVP

**Goal**: Deliver zero-write, zero-lock `sheba check` / `sheba doctor` (separating `Declared`, `On-Disk` + independent `config_observe_status` + read-only baseline drift + zero-secret readiness, `Runtime Observed` with `entry`/`host`/`cwd`-matched closed-schema `--evidence -`, blockers, and one executable `next_action`) plus non-destructive `sheba init`.

**Independent Test**:
1. Run `sheba check --json` and `sheba doctor --json` in a fresh repo (both with no `v1/ledger.json` and with a pre-existing `v1/ledger.json` baseline that differs from disk) and confirm **zero disk writes and zero lock-file creation**, accurate `Declared`/`On-Disk`/independent `config_observe_status`/write-free version fallback (`version: null, status: "unverified"` when unavailable)/closed-schema `--evidence -` (matching `entry`, `host`, AND canonical `cwd` while preserving `session_id`)/read-only drift `exit 0` (`drifted: true`), and one executable `next_action`.
2. Run `sheba init` once on an empty repo and verify it creates ONLY minimal public `<worktree>/sheba.toml` (`status: "created"`, `exit 0`).
3. Re-run `sheba init` where `sheba.toml` already exists and verify byte-for-byte preservation (`status: "preserved"`, `exit 0`).

### Tests for User Story 1

> **NOTE: Write these tests FIRST and ensure they FAIL before implementation.**

- [ ] T008 [US1] Write `L0` contract tests for zero-config `check`/`doctor` (zero writes, zero lock files, write-free version fallback, independent `on_disk.config_observe_status` preserved separately from launch state, closed-schema `--evidence -` valid retention of `session_id` & canonical `cwd` / invalid JSON or unknown keys `exit 2` / entry mismatch / same `host` + same `entry` + different worktree `cwd` mismatch keeping `runtime_observed.status == "unverified"`, pre-existing `v1/ledger.json` read-only drift `exit 0` with `drifted: true`, corrupt `v1/ledger.json` `exit 6`, single executable `next_action`), first `sheba init` creating only `sheba.toml`, and repeated `sheba init` byte-for-byte preservation in `tests/test_config_visibility.py`

### Implementation for User Story 1

- [ ] T009 [P] [US1] Implement read-only Pi native observation (safe-opening `.pi/settings.json` and read-only trust/managed-policy files extracting only verdict & source, resolving `PI_CODING_AGENT_DIR` / `affected_instances`, reporting `HostAdapterCapability.config_observe_state` per [data-model.md](data-model.md), and inspecting Pi binary version strictly via proven write-free metadata methods returning `version: null, status: "unverified"` when unavailable; zero writes, zero lock files) in `src/sheba/hosts/pi.py`
- [ ] T010 [P] [US1] Implement read-only Codex native observation (safe-opening `CODEX_HOME/config.toml`, `[projects]` trust, and observable managed-policy files extracting only verdict & source, reporting `HostAdapterCapability.config_observe_state` per [data-model.md](data-model.md), and inspecting Codex binary version strictly via proven write-free metadata methods — never invoking write-capable `codex --version` — returning `version: null, status: "unverified"` when unavailable; zero writes, zero lock files) in `src/sheba/hosts/codex.py`
- [ ] T011 [P] [US1] Implement read-only `v1/ledger.json` loader and baseline-vs-disk drift evaluator (zero disk writes, zero lock files; validating `FieldBaseline.pointer`, `FieldBaseline.value_type`, `FieldBaseline.normalized_sha256`, `LedgerTarget.target_key`, `LedgerTarget.worktree_root`, `LedgerTarget.git_dir`, `LedgerTarget.relative_path`, `LedgerTarget.target_dev`, `LedgerTarget.target_ino`, `LedgerTarget.fields`, and `LedgerTarget.pending` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md); reporting `baseline_status` per closed enum in [cli-contract.md](contracts/cli-contract.md), `drifted: true` on baseline mismatch, blocker on unresolved `pending`, and `exit 6` on corrupt schema) in `src/sheba/state.py`
- [ ] T012 [US1] Implement `sheba check` / `sheba doctor` zero-write, zero-lock report builder (integrating `hosts/pi.py`, `hosts/codex.py`, and read-only `state.py`; separating `Declared`, `On-Disk` with `config_observe_status`, zero-secret `readiness` with `provider_url_missing`, `env_var` presence only, `native_oauth: "unverified"`, and `host_managed_policy`, `Runtime Observed` with closed-schema `--evidence -` validation exiting `2` on invalid JSON/types/unknown keys and matching `entry`, `host`, AND canonical `realpath(cwd)` against `effective_cwd` while retaining verified `session_id` and `cwd`, `blockers`, and one executable `next_action` per [cli-contract.md](contracts/cli-contract.md)) and non-destructive `sheba init` (`created` vs. byte-for-byte `preserved`, `exit 0`) in `src/sheba/cli.py`, then verify `T008` passes

**Checkpoint**: User Story 1 is independently runnable and testable as a Day-1 read-only diagnostic MVP.

---

## Phase 4: User Story 2 - Three-Tier Config, Visibility Policies & Copy-Safe Clone Grants (Priority: P1)

**Goal**: Deliver closed-schema 3-layer config loading (rejecting reserved host/T3 env-var collisions), Phase 1 provenance merge (`caller-wins` vs. `profile-wins`), span-preserving `0600` `host.toml` grant editing, Phase 2 conjunctive per-item Final-State Authorization Gate on final `cwd`/args/transitive deps/endpoint locks, unauthorized provider + MCP `env_var` scrub-set computation, and copy-safe `sheba grant` / `sheba grant --revoke` with deterministic `--scope` replacement semantics.

**Independent Test**: Verify 3-layer merge order (`caller-wins` vs. `profile-wins`), 4-cell mixed `project-opt-in` + `granted-projects` conjunctive authorization, reserved env-var collision `exit 2`, `tomledit.py` comment/CRLF preservation, redacted `local.line.X.column.Y` parse errors, broken explicit config path / privilege-escalation / same-layer plugin conflict / endpoint-lock `exit 2`, missing logical ID or required `env_var` `exit 3`, omitted `visibility` fail-closed `exit 4`, explicit `grant` state transitions (initial default `["*"]`, revoke -> re-grant reusing `clone_id`, repeat `grant` atomically replacing `scopes`), linked-worktree grant inheritance, copied main clone denial `exit 4` + non-clobbering re-grant allocating a new clone ID, copied linked worktree `exit 4` with recovery guidance, `grant --revoke` causing subsequent private requests on BOTH original clone and registered linked worktree to exit `4` while copied-clone `--revoke` exits `4` preserving the original grant, idempotent repeat `--revoke` (`exit 0`), public-only selection from an ungranted dir succeeding (`exit 0`), and final `--cwd`/`-C` enforcement.

### Tests for User Story 2

> **NOTE: Write these tests FIRST and ensure they FAIL before implementation.**

- [ ] T013 [US2] Expand `tests/test_config_visibility.py` with `L0` contract tests covering 3-layer precedence (`caller-wins` vs. `profile-wins`), the 4-cell mixed `project-opt-in` + `granted-projects` conjunctive visibility matrix (neither / enabled-only -> `exit 4` / granted-only -> disabled / both -> allowed), `model_templates -> providers -> native.<host>` compat, reserved host/T3 env-var collision rejection in `ProviderRoute.env_var` & `McpEnvBinding.env_var` per [data-model.md](data-model.md) (`exit 2`), `tomledit.py` comment/CRLF preservation & semantic-diff validation, redacted `host.toml` parse coords (`local.line.X.column.Y`), broken explicit config path / privilege-escalation / same-layer plugin conflict / endpoint-lock `exit 2`, missing logical ID & missing required `env_var` ref `exit 3`, omitted `visibility` fail-closed `exit 4`, full `grant` state transitions & `--scope` semantics (initial default `["*"]`, explicit `--scope`, revoke -> re-grant reusing `clone_id` & preserving `clone_overrides`, repeat `grant` atomically replacing `scopes`), linked-worktree grant sharing, copied main clone `exit 4` + non-clobbering re-grant preserving original grant & `clone_overrides`, copied linked worktree (`cp -a wt1 wt1_copy`) `exit 4`, `grant --revoke` causing subsequent private requests on BOTH the original clone AND its registered linked worktree to exit `4` (plus idempotent repeat `--revoke` `exit 0` and copied-clone `--revoke` `exit 4` preserving the original grant), strictly `public` selection from an ungranted dir succeeding (`exit 0`), and final `--cwd`/`-C` enforcement

### Implementation for User Story 2

- [ ] T014 [P] [US2] Implement pure-Python span-preserving TOML editor for `0600` `host.toml` `[grants."<clone_id>"]` additions, updates, and removals (preserving user comments, quoting, and CRLF/LF line endings, re-parsing edited bytes via stdlib `tomllib` to assert exact semantic diff, emitting redacted `local.line.X.column.Y` on parse errors with `exit 2`, and committing atomically via `src/sheba/safeio.py`) in `src/sheba/tomledit.py`
- [ ] T015 [P] [US2] Implement closed-schema 3-layer TOML loaders (`global/config.toml`, `0600` `host.toml` inside `0700` dir with `local.line.X.column.Y` redaction, plaintext-key rejection `exit 2`, reserved env-var denylist `exit 2`, and `[hosts.codex.public]` `codex_home` mapping, untrusted `<worktree>/sheba.toml` privilege-escalation rejection `exit 2`, broken explicit config path `exit 2`, missing logical-ID `exit 3`) and Phase 1 6-step preference merge (`caller-wins` vs. `profile-wins`) with field-level provenance (`ProvenanceField.value`, `ProvenanceField.source_layer`, and `ProvenanceField.source_label` per [data-model.md](data-model.md)), validating `ModelTemplate.id`, `ModelTemplate.remote_id`, `ModelTemplate.context_window`, `ModelTemplate.max_output_tokens`, `ModelTemplate.reasoning_efforts`, `ProviderRoute.id`, `ProviderRoute.protocol`, `ProviderRoute.auth_kind`, `ProviderRoute.base_url`, `ProviderRoute.allowed_origins`, `ProviderRoute.env_var`, `ProviderRoute.visibility`, `ProviderRoute.hosts`, `PiModelNativeCompat.disabled_thinking_levels`, `PiModelNativeCompat.thinking_level_map`, `PiModelNativeCompat.max_tokens_field`, `CodexModelNativeCompat.reasoning_effort`, `CodexModelNativeCompat.native_profile`, `ModelBinding.id`, `ModelBinding.template`, `ModelBinding.remote_id`, `ModelBinding.provider`, `ModelBinding.visibility`, `ModelBinding.hosts`, `ModelBinding.native`, `PluginDeclaration.id`, `PluginDeclaration.host`, `PluginDeclaration.native_ref`, `PluginDeclaration.visibility`, `PluginDeclaration.enabled_by_default`, `McpEnvBinding.id`, `McpEnvBinding.env_var`, `McpEnvBinding.visibility`, `McpEnvBinding.hosts`, `HostInstance.id`, `HostInstance.host`, `HostInstance.root_dir`, `HostInstance.visibility`, `ProfileConfig.name`, `ProfileConfig.host`, `ProfileConfig.shim_name`, `ProfileConfig.default_model`, `ProfileConfig.plugins_enable`, `ProfileConfig.plugins_disable`, `ProfileConfig.arg_precedence`, `ProfileConfig.instance_id`, `ProjectHostSelection.default_model`, `ProjectHostSelection.profile`, `ProjectHostSelection.plugins_enable`, `ProjectHostSelection.plugins_disable`, `ProjectConfig.schema_version`, `ProjectConfig.default_host`, `ProjectConfig.default_profile`, `ProjectConfig.default_model`, `ProjectConfig.hosts`, `CloneOverride.clone_id`, `CloneOverride.default_model`, `CloneOverride.profile`, `CloneOverride.plugins_enable`, `CloneOverride.plugins_disable`, `CloneGrant.clone_id`, `CloneGrant.common_dir_realpath`, `CloneGrant.common_dir_dev`, `CloneGrant.common_dir_ino`, `CloneGrant.granted_at`, and `CloneGrant.scopes` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md) in `src/sheba/config.py`
- [ ] T016 [US2] Implement conjunctive per-item visibility/`project-opt-in` enforcement across transitive dependency closures, Phase 2 Final-State Authorization Gate (final `cwd`, normalized args, transitive dependencies, missing required `env_var` ref `exit 3`, endpoint locks `exit 2`, private-grant enforcement `exit 4`, and unauthorized `ProviderRoute` + `McpEnvBinding` `env_var` scrub-set where unauthorized wins on duplicate names) populating `EffectiveResolution.effective_cwd`, `EffectiveResolution.host`, `EffectiveResolution.subcommand`, `EffectiveResolution.provider`, `EffectiveResolution.model`, `EffectiveResolution.instance`, `EffectiveResolution.plugins_enabled`, `EffectiveResolution.plugins_disabled`, `EffectiveResolution.provenance`, `EffectiveResolution.env_vars_to_scrub`, `EffectiveResolution.authorization_verdict`, `EffectiveResolution.denial_reason`, and `EffectiveResolution.recovery_hint` per [data-model.md](data-model.md), plus `state.lock`-guarded `grant` (default `scopes = ["*"]`, re-grant after revoke reusing `clone_id`, repeat `grant` atomically replacing `scopes`, non-clobbering new clone ID allocation for copied main clones) and idempotent `grant --revoke` mutations (failing `exit 4` on copied clones without mutating original grants) via `src/sheba/tomledit.py` in `src/sheba/policy.py`
- [ ] T017 [US2] Wire 3-layer config loading, resolved `declared` provenance, and readiness checks into `sheba check`/`doctor`, and implement `sheba grant` / `sheba grant --revoke` CLI subcommands (emitting actionable copied-linked-worktree recovery guidance per [cli-contract.md](contracts/cli-contract.md)) in `src/sheba/cli.py`, then verify `T013` passes

**Checkpoint**: User Stories 1 and 2 together provide complete 3-layer config, visibility, copy-safe grants, and diagnostics.

---

## Phase 5: User Story 3 - T3 Code Exported Launchers & Safe Host Launch (Priority: P1)

**Goal**: Deliver `sheba export-bin` (4 reserved-name pre-checks, zero-write/zero-lock `--dry-run`, `state.lock`-serialized multi-`bin_dir` `v1/shims.json` SHA-256 merge, `shlex.quote`, copy-ready absolute paths) and 4-step `sheba _launch` (full-manifest PATH-loop `exit 2` vs. missing-host `exit 5`, `LC_ALL=C` minimal-env standalone probes, Pi `(provider, model)`/profile projection + `PI_OFFLINE=1` + `--mode rpc` + `--no-extensions`/explicit `-e` plugin toggle + T3 env + zero extra stdout, Codex short/long alias normalization + `(model_provider, model)`/profile projection + `[plugins."id@marketplace"].enabled` toggle + actual-backend-reuse isolation across bare and daemon/remote/unknown entrypoints, provider + MCP `env_var` scrubbing, and pre-`execve` env-disjointness assertion).

**Independent Test**: Run `tests/test_shims.py` (including normal public shim launch from an ungranted directory and the full SC-001 Day-1 walkthrough) plus isolated pinned `tests/test_host_evidence.py::test_pi_v01_launch` and `tests/test_host_evidence.py::test_codex_v01_launch`.

### Tests for User Story 3

> **NOTE: Write these tests FIRST and ensure they FAIL before implementation.**

- [ ] T018 [P] [US3] Write `L0`/`L1` shim & launch contract test suite covering all 4 reserved names + profile `shim_name` collision `exit 2`, `--dry-run` zero dir/lock/shim/manifest writes, `state.lock`-serialized concurrent multi-`bin_dir` export & independent refresh (plus lock contention `exit 4`), marker + SHA-256 protection on refresh/`--prune` `exit 4`, corrupt/schema-invalid `v1/shims.json` `exit 6`, full-manifest PATH recursion `exit 2` (for shims in default OR secondary manifest `bin_dir`) vs. zero candidates on `PATH` / missing configured binary `exit 5`, `shlex.quote` single-quote paths, standalone minimal-env `LC_ALL=C` probes vs. mixed-arg non-probes, normal strictly-`public` shim launch from an ungranted directory (and via `--cwd`/`-C` to an ungranted dir) succeeding (`exit 0`) with unauthorized private `env_var`s stripped, Pi `(provider, model)`/profile projection + `PI_OFFLINE=1` + `--mode rpc` + `-e` preservation + `--no-extensions`/explicit `-e` plugin toggle + `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` + zero extra stdout, pre-`execve` final child process env asserting `set(final_env.keys()).isdisjoint(env_vars_to_scrub)` (with unauthorized-wins duplicate handling), Codex short/long alias normalization (`-p`/`--profile`, `-m`/`--model`, `-c`/`--config`, `-C`/`--cd`, plus `=` forms) asserting identical effective selection, endpoint-lock checks, and authorization verdicts, BOTH default bare `sheba-codex` (injecting `--no-daemon` when verified, OR falling back to verified `public`-only `CODEX_HOME` + ALL private provider/MCP `env_var`s stripped when standalone is unverified) AND private `codex-corp` bare launch (`--no-daemon` when verified vs. `exit 4` when unverified), BOTH default `sheba-codex` (`public`-only root + `public` `(model_provider, model)` + ALL private env stripped even from clone A, never passing `--profile` to `app-server`) AND private `codex-corp` (`exit 4`) across the entire reused/remote/unknown Codex entrypoint matrix (`app-server`, `app-server daemon`, `remote-control`, `exec-server`, `--remote`, unknown subcommands), zero secrets in shims, and the complete SC-001 Day-1 walkthrough (`check` -> `init` -> `export-bin --dry-run` -> `export-bin` expanded absolute paths -> follow-up `check --host pi --entry t3:sheba-pi --json`) in `tests/test_shims.py`
- [ ] T019 [P] [US3] Write isolated `L2` real-host launch & plugin enable/disable tests in `tests/test_host_evidence.py`: (1) `test_pi_v01_launch` verifying `SHEBA_TEST_PI_BIN` against pinned `SHEBA_TEST_PI_EXPECTED_VERSION` (or `SHEBA_TEST_PI_SHA256`) and recording observed `(host, version, binary_sha256)`, using local fixture extension via inference-free `--mode rpc` asserting `get_state` returns expected resolved `(provider, model)`, `get_commands` confirms fixture plugin enabled vs. disabled via `--no-extensions` + explicit `-e` while sibling extensions remain intact, `PI_OFFLINE=1` + `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` preserved, and zero extra stdout bytes around native RPC JSON output; (2) `test_codex_v01_launch` verifying pinned Codex version (`0.172.0` / `SHEBA_TEST_CODEX_EXPECTED_VERSION`) and recording observed `(host, version, binary_sha256)`, covering local fixture marketplace plugin `[plugins."id@marketplace"].enabled` toggling both plugin state and plugin-provided capability, ONE live single-PID `sheba-codex app-server --stdio` started from clone A completing `initialize`/`initialized` -> `thread/start(cwd=A)` -> `thread/start(cwd=B)` asserting identical server PID, distinct thread IDs, accurate `cwd` AND expected `public` `(model_provider, model)` on BOTH threads (distinguishing public vs. private providers even when sharing `remote_id = "fast-v2"`), `config/read` + local plugin/skill listing confirming `public` markers visible and `private` markers invisible on both A and B, and live subprocess env verification confirming stripped private `env_var`s are absent, plus default bare `sheba-codex` launched while an isolated background daemon is already running (proving `--no-daemon` standalone isolation or full `public`-only fallback), plus private-profile Codex admission failing closed (`exit 4`) on `app-server`/`--remote` while enforcing verified standalone `--no-daemon` (or fail-closed `exit 4`) on bare `codex`; logging `BLOCKED`/`unverified` whenever a required host binary is absent or unpinned

### Implementation for User Story 3

- [ ] T020 [P] [US3] Implement Pi launch projection in `src/sheba/hosts/pi.py` (parsing `--cwd`, `--mode rpc`, `-e`, `--` boundaries, and exact standalone probes; projecting resolved logical `(provider, remote_model)` and profile into native Pi launch args/config; setting `PI_OFFLINE=1` default and authorized `PI_CODING_AGENT_DIR`; preserving caller `--mode rpc` and `-e` flags verbatim with zero extra stdout bytes; implementing real single-plugin enable/disable via `--no-extensions` + explicit `-e <path>` for every enabled/kept extension)
- [ ] T021 [P] [US3] Implement Codex subcommand-, alias-, and actual-backend-reuse-aware launch projection in `src/sheba/hosts/codex.py` (normalizing ALL short/long aliases and `=` forms `-p`/`--profile`, `-m`/`--model`, `-c`/`--config`, `-C`/`--cd`, `--remote`, `--no-daemon`, bare interactive, `app-server`, `daemon`, `remote-control`, `exec-server`, `exec`, `review`, `--` boundaries, and exact standalone probes BEFORE Phase 1/2 resolution; projecting BOTH resolved `provider` (`model_provider`) AND `model` via trusted native profile or verified `-c model_provider=...` + `-c model=...` and toggling plugins via `[plugins."<id>@<marketplace>"].enabled = true|false` rather than `--enable`/`--disable` feature flags; forbidding `--profile` on `app-server`; selecting isolation by actual backend reuse: injecting `--no-daemon` on verified bare `codex` without `--remote` for default, public, AND private launches, falling back to full `public`-only `CODEX_HOME` + stripping ALL declared `granted-projects` provider/MCP `env_var`s for default/public launches across unverified-standalone or reused/remote/unknown entrypoints (`app-server`, `app-server daemon`, `remote-control`, `exec-server`, `--remote`, unknown subcommands) even when started from clone A, and failing closed `exit 4` on `granted-projects` profiles whenever verified standalone isolation or per-thread authorization is absent)
- [ ] T022 [US3] Implement `export-bin` (pre-write syntax & collision checks across all 4 reserved names `sheba-pi`/`sheba-codex`/`sheba-dsh`/`sheba-agy` and all profile `shim_name`s `exit 2` with zero writes, zero-write/zero-dir/zero-lock `--dry-run`, `state.lock`-serialized manifest re-read/merge preserving sibling `bin_dir` entries, pre-write marker + SHA-256 verification against `0600` `v1/shims.json` on refresh/`--prune` `exit 4` unless `--force`, corrupt/schema-invalid `v1/shims.json` `exit 6`, `0700` zero-secret POSIX shims using `shlex.quote(sheba_bin)`, copy-ready expanded absolute paths, validating `ShimManifest.schema_version`, `ShimManifest.directories`, `ShimRecord.name`, `ShimRecord.host`, `ShimRecord.profile`, `ShimRecord.sha256`, and `ShimRecord.sheba_bin` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md)) and 4-step `_launch` (recursion/PATH-loop guard checking `SHEBA_SHIM_DEPTH`, active `export.bin_dir`, current shim dir, ALL `v1/shims.json` `directories`, `(st_dev, st_ino)`, and Sheba marker so first `PATH` candidate resolving to a shim exits `2` while zero candidates/missing binary exits `5`, exact standalone `--version`/`-V`/`--help`/`-h` minimal-env `LC_ALL=C` passthrough before config/grant checks while routing mixed args through full resolution, adapter alias normalization + Phase 1/2 & actual-backend-reuse gate, and sanitized `os.execve` stripping `EffectiveResolution.env_vars_to_scrub` per [data-model.md](data-model.md), preserving `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN`, asserting `set(final_env.keys()).isdisjoint(EffectiveResolution.env_vars_to_scrub)` immediately pre-`execve`, and emitting zero extra `stdout`) in `src/sheba/shims.py`
- [ ] T023 [US3] Wire `sheba export-bin` and `sheba _launch` subcommands plus shim freshness/status reporting in `check`/`doctor` per [cli-contract.md](contracts/cli-contract.md) in `src/sheba/cli.py`, verify `T018` passes, and run `T019` recording each host's honest `ExecutionStatus` / `CapabilityState` (`PASS`/`passed`, `BLOCKED`/`unverified` if a host binary is absent or unpinned, or `FAIL`/`failed` on regression) without blocking US4

**Checkpoint**: Required `v0.1` launch implementation (US1 + US2 + US3) is functionally complete; US4 can proceed immediately regardless of local `pi` availability while `T032` enforces full `SC-005` release admission.

---

## Phase 6: User Story 4 - Zero-Secret-Open & Safe Local Filesystem Boundaries (Priority: P2)

**Goal**: Prove dual-layer zero-secret-open (`open() == 0` up to `execve`) and filesystem/permission boundaries across **all shipped `v0.1` CLI subcommands** without depending on US5 `L2` native write admission.

**Independent Test**: Run `tests/test_secret_boundary.py` confirming both in-process CLI subprocess audit hook and `strace` positive controls fail on intentional canary opens while every shipped `v0.1` CLI subcommand records zero canary opens on `auth.json`, keychains, and `sessions/` and zero canary leaks across `stdout`, `stderr`, JSON, and exported shims.

### Tests for User Story 4

> **NOTE: Write these tests FIRST and ensure they FAIL before final audit hardening.**

- [ ] T024 [US4] Write dual-layer `L1` secret & filesystem boundary test suite (using the shared audit helper in `tests/conftest.py` to run Python `sys.addaudithook` inside the actual CLI subprocess AND `strace -f -e trace=file,openat,openat2,execve` bounded up to target `execve` for `_launch`, with explicit positive controls for both layers; asserting `open() == 0` on synthetic canary `auth.json`, keychain, and `sessions/` files AND zero canary leakage across `stdout`, `stderr`, JSON, and exported shims across ALL shipped `v0.1` CLI subcommands — full execution paths for `check`/`doctor`/`init`/`grant`/`export-bin`/`_launch`, plus safe read-only/refusal paths for `claim`/`release`/`sync`/`recover` whenever registered in the CLI so `SC-003` covers 100% of shipped subcommands without requiring US5 `L2` write admission; rejecting `0644 host.toml`/wrong owner/non-`0700` config dir/plaintext key `exit 2`; verifying zero lock files on `check`/`doctor`; rejecting symlinks/hardlinks/`..`/non-regular files across config, state, native mixed config, and read-only trust/managed-policy reads; logging `BLOCKED`/`unverified` if `strace` is unavailable) in `tests/test_secret_boundary.py`

### Implementation for User Story 4

- [ ] T025 [US4] Audit and harden all launch-gate modules (`src/sheba/cli.py`, `src/sheba/config.py`, `src/sheba/policy.py`, `src/sheba/shims.py`, `src/sheba/safeio.py`, `src/sheba/tomledit.py`, `src/sheba/git_identity.py`, `src/sheba/state.py`, `src/sheba/hosts/pi.py`, `src/sheba/hosts/codex.py`) to guarantee zero readable opens on credential/keychain/session paths up to `os.execve`, zero writes and zero lock files on `check`/`doctor`, strict `safeio` data-file opens (including trust/managed-policy reads extracting only verdict & source), redacted error reporting (`PathError` and `local.line.X.column.Y` never leaking sensitive local paths, raw private URLs, or secrets while preserving public CLI outputs such as `effective_cwd` and expanded `export-bin` shim paths per [cli-contract.md](contracts/cli-contract.md)), then verify `T024` passes

**Checkpoint**: Full **Required `v0.1` Launch Release Gate** code & offline security suite (US1–US4) are complete and verified independently of US5 native write admission.

---

## Phase 7: User Story 5 - Capability-Gated Shared Native-File Sync & Recovery (Priority: P3)

**Goal**: Deliver independently capability-gated (`host@version x target`) byte-preserving native-file sync, pre-diff credential-ref guarding on ALL targets, Target B redacted-diff fallback, admitted shared/Git private-item fencing, 11-row `(B, C, D)` drift control, ledger-only `claim`/`claim --accept-current`/`release`, read-only no-`pending` `recover` fast path + full in-lock re-read on BOTH `sync` and `recover`, and 4-boundary + 3-rule `recover`.

**Independent Test**: Run `tests/test_sync_recover.py` (offline `L0`/`L1`, including full admitted-write dual-layer zero-secret-open auditing for `claim`/`release`/`sync`/`recover`) plus per-target `tests/test_host_evidence.py::test_pi_settings_write_window` (`L2`), confirming Target A never vouches for Target B while admitted targets pass every drift, private-fence, endpoint-mismatch, and crash-recovery invariant (and unverified/unmet targets stay read-only without blocking launch delivery).

### Tests for User Story 5

> **NOTE: Write these tests FIRST and ensure they FAIL before implementation.**

- [ ] T026 [P] [US5] Write `L0`/`L1` sync, recovery & admitted-write secret-boundary contract test suite in `tests/test_sync_recover.py` covering Target A never vouching for Target B, pre-diff cred-ref guard on Target A and Target B returning `exit 4` with zero diff on raw plaintext, Target B with valid cred refs and private `D` still outputting redacted diff + native guidance `exit 4` zero writes, shared/Git private write fence blocking `granted-projects` on admitted `create`/`update`, all 11 `(B, C, D)` rows including sibling drift block and `drifted` rejecting `--accept-current`, byte-preserving JSON edits & JSONC/duplicate-key `exit 4`, multi-instance endpoint mismatch block, non-TTY `noop` `exit 0` without `--yes` vs. non-TTY planned writes `exit 4`, `recover` read-only pre-check fast path for Boundaries 1 & 4 exiting `0` with zero writes and zero lock-file creation even when the host write window is unavailable, in-lock re-read aborts on BOTH `sync` and `recover` (when `pending` exists) including grant or affected `models.json` changes during `recover` -> `exit 4` preserving `pending` & old `B`, ledger-only `claim`/`claim --accept-current`/`release` blocked by `pending`, inode-replacement & lost-ledger invalidation vs. corrupt ledger `exit 6`, all 4 crash boundaries + 3-rule `recover` including recreated parent dir & same-digest new inode halt, unknown `.sheba-tmp-*` preserved, zero `.bak.*` litter, AND full admitted-write dual-layer `L1` zero-secret-open + canary-leakage auditing (reusing `tests/conftest.py`) across `sheba claim`, `sheba release`, `sheba sync`, and `sheba recover`
- [ ] T027 [P] [US5] Add per-target `L2` write-window verification test (`test_pi_settings_write_window`, requiring both exclusive write-window proof and one real state-changing write against pinned isolated Pi, recording full 4-state `ExecutionStatus` (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) separately from `CapabilityState` (`passed`/`failed`/`unmet`/`unverified`) and never vouching for any other target; depends on `T019`) in `tests/test_host_evidence.py`

### Implementation for User Story 5

- [ ] T028 [P] [US5] Implement strict RFC 8259 JSON tokenizer/span parser and byte-preserving JSON Pointer editor (rejecting JSONC, trailing commas, duplicate keys, non-object roots, and invalid RFC 6901 pointers with `exit 4`, keeping untouched formatting and unknown keys byte-for-byte intact; depends on `T026` failing tests) in `src/sheba/jsonedit.py`
- [ ] T029 [P] [US5] Implement the shared pre-diff native credential-reference projection guard (verifying every adapter-declared native auth leaf contains strictly an approved full `$VAR` or `${VAR}` ref -> `exit 4`, zero diff output on raw plaintext, invoked for both admitted and unadmitted targets before diff/baseline/write) and the shared/Git file private-item write fence (forbidding `granted-projects` items in `create`/`update` on `shared_host_config` or `git_tracked` targets -> `exit 4`; depends on `T025` and `T026`) in `src/sheba/policy.py`
- [ ] T030 [US5] Extend `src/sheba/state.py` (depends on `T011`, `T028`, `T029`) with `state.lock`, atomic `0600` `v1/ledger.json` persistence validating `PendingIntent.txid`, `PendingIntent.parent_dev`, `PendingIntent.parent_ino`, `PendingIntent.pre_exists`, `PendingIntent.pre_dev`, `PendingIntent.pre_ino`, `PendingIntent.pre_digest`, `PendingIntent.expected_digest`, `PendingIntent.staged_dev`, `PendingIntent.staged_ino`, `PendingIntent.temp_name`, and `PendingIntent.next_fields` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md), 11-row `(B, C, D)` group-atomic decision engine (`noop` zero writes), inode-replacement & lost-ledger invalidation (`needs_claim`, `exit 4`) vs. corrupt ledger (`exit 6`), ledger-only `claim`/`claim --accept-current` (Row 9 only; Row 8 `drifted` -> `exit 4`)/`release` (all exiting `4` when `pending` exists), 4-boundary atomic staging (zero `.bak.*` litter), and `recover` (Step 1 read-only pre-check for Boundaries 1 & 4 exiting `0` with zero writes & zero lock files even without write window; Step 2 only when `pending` exists: acquire active write window + `state.lock` + full in-lock re-read + Rule 1/2/3 preserving disk, old `B`, and `pending` on conflict or grant/`models.json` drift -> `exit 4`)
- [ ] T031 [US5] Integrate per-`host@version x target` write-admission gating (`WriteTargetAdmission.admitted` per [data-model.md](data-model.md)), multi-instance same-provider different-endpoint detection across affected `models.json`, and Pi `.pi/settings.json` (`/defaultProvider`, `/defaultModel`) sync hooks in `src/sheba/hosts/pi.py` (depends on `T020`, `T030`), and wire `claim`, `release`, `sync` (exact 6-step order from [cli-contract.md](contracts/cli-contract.md): pre-diff cred-ref guard -> unadmitted Target B redacted diff + native guidance `exit 4` -> admitted shared/Git private-item fence -> TTY/`--yes` for planned writes only while `noop` exits `0` -> per-op write window + `state.lock` full re-read -> 11-row atomic commit), and `recover` in `src/sheba/cli.py` (depends on `T023`, `T030`), then verify `T026` (`tests/test_sync_recover.py`) and `T024` (`tests/test_secret_boundary.py` including newly registered subcommands) pass, and execute `T027` (`test_pi_settings_write_window`) recording exact `ExecutionStatus` (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) separately from `CapabilityState` (`passed`/`failed`/`unmet`/`unverified`, unlocking writes ONLY on `passed`, keeping target read-only on `unmet`/`unverified`, and treating `FAIL`/`failed` as a real regression)

**Checkpoint**: Capability-gated shared native-file sync and deterministic recovery are independently verified per `host@version x target`.

---

## Phase 8: Polish & Cross-Cutting Verification

**Purpose**: Run exact `ROADMAP.md`/`quickstart.md` Launch Release Gate checks + warm latency benchmark, packaging & guardrail checks, independent US5 write-admission recording, and post-gate documentation updates.

- [ ] T032 Run **Required `v0.1` Launch Release Gate** verification (`uv run --frozen --offline ruff format --check .`, `uv run --frozen --offline ruff check .`, `uv run --frozen --offline pytest -q tests/test_config_visibility.py tests/test_shims.py tests/test_secret_boundary.py`, `tests/test_host_evidence.py::test_pi_v01_launch`, `tests/test_host_evidence.py::test_codex_v01_launch`, the Day-1 walkthrough, and the warm local-SSD latency diagnostic benchmark — 50-file repo, 2 warm-ups + 10 timed runs, p50 `< 50 ms` `_launch` pre-`execve` and `< 150 ms` `check --json` — over `src/sheba/` per [quickstart.md](quickstart.md) and [ROADMAP.md](../../ROADMAP.md)), requiring BOTH pinned Pi & Codex `L2` suites and dual-layer `test_secret_boundary.py` to pass (`BLOCKED`/`unverified` leaves the `v0.1` release gate unmet) and recording exact `ExecutionStatus` (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) strictly separate from `CapabilityState` (`passed`/`failed`/`unmet`/`unverified`)
- [ ] T033 [P] Verify prebuilt pure-Python wheel build (`uv build --wheel --out-dir dist`), offline no-sudo install (`uv pip install --offline --no-build --no-deps`) in a clean temporary venv per [quickstart.md](quickstart.md), `.githooks/pre-commit`, `.githooks/commit-msg`, `git diff --check`, and locked `PYTHONWARNINGS=error uv run --no-project --locked --no-build --script .github/scripts/verify_repo.py` (`pull_request` and `push`) (`pyproject.toml`, `uv.lock`)
- [ ] T034 [P] Run independent **US5 Capability-Gated Native Write Admission** verification (depends on `T031`; runs `uv run --frozen --offline pytest -q tests/test_sync_recover.py` and `tests/test_host_evidence.py::test_pi_settings_write_window` per [quickstart.md](quickstart.md)), recording full `ExecutionStatus` (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) separately from per-target `CapabilityState` (`passed` unlocks writes; `unmet` or `unverified` keeps target read-only without blocking `v0.1` launch delivery; `FAIL`/`failed` reports a real regression)
- [ ] T035 Post-Gate Documentation & Final Hygiene (runs **only after** `T032` and `T033` judge the `v0.1` Launch Release Gate passed): update user-facing status notes in [README.md](../../README.md) and [README.zh-CN.md](../../README.zh-CN.md) keeping any blocked/unmet/unverified capabilities (including unadmitted US5 targets) honestly labeled, then re-run `git diff --check` and locked `.github/scripts/verify_repo.py` (`pull_request` and `push`)

---

## Dependencies & Execution Order

### Phase Dependencies
- **Phase 1 (Setup)** -> **Phase 2 (Foundational)** -> **Phases 3–6 (Required `v0.1` Launch Release Gate implementation: US1 -> US2 -> US3 -> US4)** -> **`T032` + `T033` (Launch Release Gate Verification)** -> **`T035` (Post-Gate Docs)**.
- **Phase 7 (US5)** + **`T034` (Per-Target Write-Admission Verification)** are independently gated per `host@version x target` and never block `v0.1` launch release.

### Shared-File & Cross-Story Dependencies
- **US1 (`T008`–`T012`)**: Starts immediately after Phase 2 (`T004`–`T007`); introduces read-only baseline loading in `src/sheba/state.py` (`T011`).
- **US2 (`T013`–`T017`)**: Starts after US1 (`T012`); `T015` owns `src/sheba/config.py` (3-layer loaders + Phase 1 merge/provenance); `T016` owns `src/sheba/policy.py` (visibility, Phase 2 auth, env scrub, grant/revoke).
- **US3 (`T018`–`T023`)**: Starts after US2 (`T017`); owns launch projection in `src/sheba/hosts/pi.py` (`T020`) and `src/sheba/hosts/codex.py` (`T021`), `src/sheba/shims.py` (`T022`), `tests/test_shims.py` (`T018`), and base `tests/test_host_evidence.py` (`T019`). `T023` gates on `T018` passing while honestly recording `T019` (`PASS`/`BLOCKED`/`FAIL`) so US4 is never stalled by an absent `pi` binary.
- **US4 (`T024`–`T025`)**: Creates `tests/test_secret_boundary.py` (`T024`, auditing all shipped CLI subcommands via safe read-only/refusal paths for any registered US5 subcommands) and audits/hardens all launch-gate modules (`T025`, including `src/sheba/policy.py`) once US3 (`T023`) completes.
- **US5 (`T026`–`T031`)**: Explicit tests-first & file-ownership edges prevent parallel write collisions:
  - `T026` (`tests/test_sync_recover.py`) runs first in US5 (reusing `tests/conftest.py` audit helpers); `T027` (`tests/test_host_evidence.py`) waits for `T019`.
  - `T028` (`src/sheba/jsonedit.py`) waits for `T026` failing tests.
  - `T029` (`src/sheba/policy.py`) waits for `T025` (US4 hardening) AND `T026`.
  - `T030` (`src/sheba/state.py`) waits for `T011`, `T028`, and `T029`.
  - `T031` (`src/sheba/hosts/pi.py` & `src/sheba/cli.py`) waits for `T020`, `T023`, and `T030`.
  - `T034` runs after `T031` (recording full `ExecutionStatus` and `CapabilityState` per target without blocking `T032`–`T033`).

### Parallel Execution Examples

```text
# Phase 2 (after T004 src/sheba/types.py):
T005 [P] src/sheba/safeio.py
T006 [P] src/sheba/hosts/base.py & src/sheba/hosts/__init__.py
# then T007 src/sheba/git_identity.py (depends on T005)

# Phase 3 (US1, after T008 tests/test_config_visibility.py fails):
T009 [P] [US1] src/sheba/hosts/pi.py (read-only observer)
T010 [P] [US1] src/sheba/hosts/codex.py (read-only observer)
T011 [P] [US1] src/sheba/state.py (read-only v1/ledger.json baseline loader)
# then T012 [US1] src/sheba/cli.py & verify T008 passes

# Phase 4 (US2, after T013 tests/test_config_visibility.py fails):
T014 [P] [US2] src/sheba/tomledit.py
T015 [P] [US2] src/sheba/config.py (loaders + Phase 1 merge/provenance)
# then T016 [US2] src/sheba/policy.py -> T017 [US2] src/sheba/cli.py & verify T013 passes

# Phase 5 (US3 — write failing tests in parallel first):
T018 [P] [US3] tests/test_shims.py
T019 [P] [US3] tests/test_host_evidence.py (pinned test_pi_v01_launch & test_codex_v01_launch)
# then implement host launch adapters in parallel:
T020 [P] [US3] src/sheba/hosts/pi.py (launch projection)
T021 [P] [US3] src/sheba/hosts/codex.py (launch projection)
# then T022 [US3] src/sheba/shims.py -> T023 [US3] src/sheba/cli.py & verify T018 passes (+ record T019)

# Phase 7 (US5 — write failing tests in parallel first):
T026 [P] [US5] tests/test_sync_recover.py (11-row/4-boundary/Target-B + admitted-write dual-layer audit)
T027 [P] [US5] tests/test_host_evidence.py (test_pi_settings_write_window, after T019)
# then implement independent US5 modules in parallel (after T025 & T026):
T028 [P] [US5] src/sheba/jsonedit.py
T029 [P] [US5] src/sheba/policy.py (pre-diff cred-ref guard & shared-file private fence)
# then T030 [US5] src/sheba/state.py -> T031 [US5] src/sheba/hosts/pi.py & src/sheba/cli.py

# Phase 8 (Polish — independent checks in parallel):
T032     Required v0.1 Launch Release Gate verification (exact ROADMAP/quickstart commands + latency benchmark)
T033 [P] Prebuilt wheel build, offline install & repo guardrails
T034 [P] Independent US5 per-target write-admission recording (after T031)
# then T035 Post-Gate README updates & final verify_repo.py (only after T032 + T033 pass)
```

### Implementation Strategy
- **MVP First (User Story 1)**: Phase 1 + Phase 2 + Phase 3 (`T001`–`T012`) -> independently runnable zero-config `check`/`doctor` (with read-only baseline drift & independent `config_observe_status`) + `init`.
- **Required `v0.1` Launch Release Gate**: MVP + Phase 4 (**US2**) + Phase 5 (**US3**) + Phase 6 (**US4**) (`T013`–`T025`) + Launch Gate Verification (`T032` + `T033`, requiring BOTH pinned Pi & Codex `L2` + dual-layer `test_secret_boundary.py` across all shipped subcommands).
- **Post-Gate Documentation**: `T035` runs ONLY after the `v0.1` Launch Release Gate (`T032` + `T033`) passes.
- **Independent Capability-Gated Extension (US5)**: Phase 7 (`T026`–`T031`) + `T034`, admitted independently per `host@version x target` without blocking `v0.1` launch delivery.
