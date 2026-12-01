# Tasks: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Input**: Design documents from `specs/001-v01-core-launch/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [config-schema.md](contracts/config-schema.md), [cli-contract.md](contracts/cli-contract.md), [quickstart.md](quickstart.md)

**Tests**: Included explicitly because [ROADMAP.md](../../ROADMAP.md), [spec.md](spec.md), and [quickstart.md](quickstart.md) mandate `L0`/`L1`/`L2` exit-gate suites (`tests/test_config_visibility.py`, `tests/test_shims.py`, `tests/test_secret_boundary.py`, `tests/test_sync_recover.py`, `tests/test_host_evidence.py`).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`–`[US5]`) for user story phases only (omitted in Setup, Foundational, and Polish phases)
- Every task includes exact file path(s) and cites canonical field constraints via [data-model.md](data-model.md) (`Entity.field`)

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Initialize Python 3.12+ stdlib-first package structure, pinned offline lockfile, linter/formatter config, and hermetic test fixtures.

- [ ] T001 Create package skeleton (`src/sheba/__init__.py`, `src/sheba/__main__.py`, `src/sheba/hosts/__init__.py`) and `pyproject.toml` (Python `>=3.12`, zero runtime dependencies, `sheba` console script entrypoint, `ruff` & `pytest` dev dependencies) at repository root
- [ ] T002 Generate pinned `uv.lock` via `uv lock` and verify offline dev environment sync (`uv sync --frozen --dev`) at repository root (`uv.lock`)
- [ ] T003 [P] Create shared hermetic test harness (isolated `HOME`/`XDG`, temporary Git repos & registered linked worktrees, fake host binaries, synthetic canary credential/session files, local Pi fixture extension registering a unique RPC command, and local Codex fixture marketplace plugin providing an observable capability) in `tests/conftest.py`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core types, safe local data-file I/O primitives, host adapter protocol/capabilities, and copy-safe Git clone/worktree identity required by all user stories.

**⚠️ CRITICAL**: Complete Phase 2 before starting any user story phase.

- [ ] T004 Implement core enumerations (`ExitCode`, `Visibility`, `SourceLayer`, `HostId`, `ExecutionStatus`, `CapabilityState`, `ArgPrecedence`, `TargetPurpose`, `JsonValueType`, `FieldDecisionState`), redacted error hierarchy, and canonical dataclasses per [data-model.md](data-model.md) in `src/sheba/types.py`
- [ ] T005 [P] Implement safe local data-file I/O primitives (`dir_fd`, `O_NOFOLLOW`, `O_CLOEXEC`, `lstat`/`fstat`, `uid == euid` + `0600`/`0700` checks, regular-file & `st_nlink == 1` enforcement across all authorized local data-file opens including configs, state, native mixed configs, and read-only trust/managed-policy files, redacted `PathError`, same-dir atomic `.sheba-tmp-*` + `fsync` + `os.replace`, and non-blocking `fcntl.flock` with `LockBusy`/`Conflict`) in `src/sheba/safeio.py`
- [ ] T006 [P] Define `HostAdapter` protocol, adapter-declared native auth-field declarations, adapter registry, and capability dataclasses validating `WriteTargetAdmission.target_relpath`, `WriteTargetAdmission.purpose`, `WriteTargetAdmission.version_write_window_state`, `WriteTargetAdmission.real_state_changing_write_state`, `WriteTargetAdmission.admitted`, `HostAdapterCapability.host`, `HostAdapterCapability.pinned_version`, `HostAdapterCapability.subcommand_matrix`, `HostAdapterCapability.launch_projection_state`, `HostAdapterCapability.plugin_toggle_state`, and `HostAdapterCapability.write_targets` per [data-model.md](data-model.md) in `src/sheba/hosts/base.py` and `src/sheba/hosts/__init__.py`
- [ ] T007 Implement Git `common-dir` resolution, reverse `gitdir` back-pointer verification, and non-clobbering `<common-dir>/sheba-clone-id` allocation (allocating a new 32-hex `clone_id` when re-granting a `cp -a` copied main clone whose existing ID is bound elsewhere in `host.toml`, while rejecting copied linked worktrees with `exit 4`) populating `WorktreeIdentity.worktree_root`, `WorktreeIdentity.is_linked_worktree`, `WorktreeIdentity.common_dir_realpath`, `WorktreeIdentity.common_dir_dev`, `WorktreeIdentity.common_dir_ino`, and `WorktreeIdentity.reverse_gitdir_valid` per [data-model.md](data-model.md) in `src/sheba/git_identity.py`

**Checkpoint**: Foundation ready — user stories can now proceed in priority order (or in parallel across distinct modules).

---

## Phase 3: User Story 1 - Zero-Config Inspection, Readiness & Minimal Scaffolding (Priority: P1) 🎯 MVP

**Goal**: Deliver zero-write, zero-lock `sheba check` / `sheba doctor` (separating `Declared`, `On-Disk` + zero-secret readiness, `Runtime Observed` with closed-schema `--evidence -`, blockers, and one executable `next_action`) plus non-destructive `sheba init`.

**Independent Test**: Run `sheba check --json`, `sheba doctor --json`, and `sheba init` in a fresh repo with no Sheba config and confirm zero disk writes, zero lock files, write-free version fallback (`version: null, status: "unverified"` when unavailable), closed-schema `--evidence -` handling, read-only drift `exit 0` (`drifted: true`), one executable `next_action`, and byte-for-byte preservation on repeated `sheba init`.

### Implementation for User Story 1

- [ ] T008 [P] [US1] Implement read-only Pi native observation (safe-opening `.pi/settings.json` and read-only trust/managed-policy files extracting only verdict & source, resolving `PI_CODING_AGENT_DIR` / `affected_instances`, and inspecting Pi binary version strictly via proven write-free metadata methods returning `version: null, status: "unverified"` when unavailable; zero writes, zero lock files) in `src/sheba/hosts/pi.py`
- [ ] T009 [P] [US1] Implement read-only Codex native observation (safe-opening `CODEX_HOME/config.toml`, `[projects]` trust, and observable managed-policy files extracting only verdict & source, and inspecting Codex binary version strictly via proven write-free metadata methods — never invoking write-capable `codex --version` — returning `version: null, status: "unverified"` when unavailable; zero writes, zero lock files) in `src/sheba/hosts/codex.py`
- [ ] T010 [US1] Implement `sheba check` / `sheba doctor` zero-write, zero-lock report builder (separating `Declared`, `On-Disk`, zero-secret `readiness` with `provider_url_missing`, `env_var` presence only, `native_oauth: "unverified"`, and `host_managed_policy`, `Runtime Observed` with closed-schema `--evidence -` validation exiting `2` on invalid JSON/types/unknown keys and refusing entry/host mismatches, `blockers`, and one executable `next_action` per [cli-contract.md](contracts/cli-contract.md)) and non-destructive `sheba init` (`created` vs. byte-for-byte `preserved`, `exit 0`) in `src/sheba/cli.py`
- [ ] T011 [US1] Add `L0` tests for zero-config `check`/`doctor` (zero writes, zero lock files, write-free version fallback, closed-schema `--evidence -` valid/invalid/entry-mismatch cases, read-only drift `exit 0` with `drifted: true`, single executable `next_action`) and non-destructive repeated `sheba init` in `tests/test_config_visibility.py`

**Checkpoint**: User Story 1 is independently runnable and testable as a Day-1 read-only diagnostic MVP.

---

## Phase 4: User Story 2 - Three-Tier Config, Visibility Policies & Copy-Safe Clone Grants (Priority: P1)

**Goal**: Deliver closed-schema 3-layer config loading, span-preserving `0600` `host.toml` grant editing, Phase 1 provenance merge (`caller-wins` vs. `profile-wins`, `project-opt-in`), Phase 2 Final-State Authorization Gate on final `cwd`/args/transitive deps/endpoint locks, unauthorized provider + MCP `env_var` scrub-set computation, and copy-safe `sheba grant` / `sheba grant --revoke`.

**Independent Test**: Verify 3-layer merge order (`caller-wins` vs. `profile-wins`), `project-opt-in`, `tomledit.py` comment/CRLF preservation, redacted `local.line.X.column.Y` parse errors, privilege-escalation & same-layer plugin conflict `exit 2`, missing logical ID `exit 3`, omitted `visibility` fail-closed `exit 4`, linked-worktree grant inheritance, copied main clone denial `exit 4` + non-clobbering re-grant allocating a new `clone_id`, copied linked worktree `exit 4` with recovery guidance, idempotent `grant --revoke`, endpoint-lock `exit 2`, and final `--cwd`/`-C` enforcement.

### Implementation for User Story 2

- [ ] T012 [P] [US2] Implement pure-Python span-preserving TOML editor for `0600` `host.toml` `[grants."<clone_id>"]` additions and removals (preserving user comments, quoting, and CRLF/LF line endings, re-parsing edited bytes via stdlib `tomllib` to assert exact semantic diff, emitting redacted `local.line.X.column.Y` on parse errors with `exit 2`, and committing atomically via `safeio.py`) in `src/sheba/tomledit.py`
- [ ] T013 [P] [US2] Implement closed-schema 3-layer TOML loaders (`global/config.toml`, `0600` `host.toml` inside `0700` dir with `local.line.X.column.Y` redaction and plaintext-key rejection `exit 2`, untrusted `<worktree>/sheba.toml` privilege-escalation rejection `exit 2`, and missing logical-ID `exit 3`) validating `ModelTemplate.id`, `ModelTemplate.remote_id`, `ModelTemplate.context_window`, `ModelTemplate.max_output_tokens`, `ModelTemplate.reasoning_efforts`, `ProviderRoute.id`, `ProviderRoute.protocol`, `ProviderRoute.auth_kind`, `ProviderRoute.base_url`, `ProviderRoute.allowed_origins`, `ProviderRoute.env_var`, `ProviderRoute.visibility`, `ProviderRoute.hosts`, `PiModelNativeCompat.disabled_thinking_levels`, `PiModelNativeCompat.thinking_level_map`, `PiModelNativeCompat.max_tokens_field`, `CodexModelNativeCompat.reasoning_effort`, `CodexModelNativeCompat.native_profile`, `ModelBinding.id`, `ModelBinding.template`, `ModelBinding.remote_id`, `ModelBinding.provider`, `ModelBinding.visibility`, `ModelBinding.hosts`, `ModelBinding.native`, `PluginDeclaration.id`, `PluginDeclaration.host`, `PluginDeclaration.native_ref`, `PluginDeclaration.visibility`, `PluginDeclaration.enabled_by_default`, `McpEnvBinding.id`, `McpEnvBinding.env_var`, `McpEnvBinding.visibility`, `McpEnvBinding.hosts`, `HostInstance.id`, `HostInstance.host`, `HostInstance.root_dir`, `HostInstance.visibility`, `ProfileConfig.name`, `ProfileConfig.host`, `ProfileConfig.shim_name`, `ProfileConfig.default_model`, `ProfileConfig.plugins_enable`, `ProfileConfig.plugins_disable`, `ProfileConfig.arg_precedence`, `ProfileConfig.instance_id`, `ProjectHostSelection.default_model`, `ProjectHostSelection.profile`, `ProjectHostSelection.plugins_enable`, `ProjectHostSelection.plugins_disable`, `ProjectConfig.schema_version`, `ProjectConfig.default_host`, `ProjectConfig.default_profile`, `ProjectConfig.default_model`, `ProjectConfig.hosts`, `CloneOverride.clone_id`, `CloneOverride.default_model`, `CloneOverride.profile`, `CloneOverride.plugins_enable`, `CloneOverride.plugins_disable`, `CloneGrant.clone_id`, `CloneGrant.common_dir_realpath`, `CloneGrant.common_dir_dev`, `CloneGrant.common_dir_ino`, `CloneGrant.granted_at`, and `CloneGrant.scopes` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md) in `src/sheba/config.py`
- [ ] T014 [US2] Implement Phase 1 6-step preference merge (`caller-wins` vs. `profile-wins`, `project-opt-in` gating) populating `ProvenanceField.value`, `ProvenanceField.source_layer`, and `ProvenanceField.source_label`, Phase 2 Final-State Authorization Gate (final `cwd`, args, transitive dependencies, endpoint locks `exit 2`, private-grant enforcement `exit 4`, and unauthorized `ProviderRoute` + `McpEnvBinding` `env_var` scrub-set where unauthorized wins on duplicate names) populating `EffectiveResolution.effective_cwd`, `EffectiveResolution.host`, `EffectiveResolution.subcommand`, `EffectiveResolution.provider`, `EffectiveResolution.model`, `EffectiveResolution.instance`, `EffectiveResolution.plugins_enabled`, `EffectiveResolution.plugins_disabled`, `EffectiveResolution.provenance`, `EffectiveResolution.env_vars_to_scrub`, `EffectiveResolution.authorization_verdict`, `EffectiveResolution.denial_reason`, and `EffectiveResolution.recovery_hint` per [data-model.md](data-model.md), plus `state.lock`-guarded `grant` (non-clobbering new `clone_id` allocation for copied main clones) and idempotent `grant --revoke` mutations via `tomledit.py` in `src/sheba/policy.py`
- [ ] T015 [US2] Wire 3-layer config loading, resolved `declared` provenance, and readiness checks into `sheba check`/`doctor`, and implement `sheba grant` / `sheba grant --revoke` CLI subcommands (emitting actionable copied-linked-worktree recovery guidance per [cli-contract.md](contracts/cli-contract.md)) in `src/sheba/cli.py`
- [ ] T016 [US2] Expand `tests/test_config_visibility.py` to cover 3-layer precedence (`caller-wins` vs. `profile-wins`), `project-opt-in`, `model_templates -> providers -> native.<host>` compat, `tomledit.py` comment/CRLF preservation and semantic-diff validation, redacted `host.toml` parse coords (`local.line.X.column.Y`), privilege-escalation & same-layer plugin conflict `exit 2`, missing logical ID `exit 3`, omitted `visibility` fail-closed `exit 4`, linked-worktree grant sharing, copied main clone `exit 4` + non-clobbering re-grant preserving original grant & `clone_overrides`, copied linked worktree (`cp -a wt1 wt1_copy`) `exit 4`, idempotent `grant --revoke`, endpoint-lock `exit 2`, and final `--cwd`/`-C` enforcement

**Checkpoint**: User Stories 1 and 2 together provide complete 3-layer config, visibility, copy-safe grants, and diagnostics.

---

## Phase 5: User Story 3 - T3 Code Exported Launchers & Safe Host Launch (Priority: P1)

**Goal**: Deliver `sheba export-bin` (4 reserved-name pre-checks, zero-write `--dry-run`, multi-`bin_dir` `v1/shims.json` SHA-256 digests, `shlex.quote`, copy-ready absolute paths) and 4-step `sheba _launch` (recursion/binary check, `LC_ALL=C` minimal-env standalone probes, Pi `PI_OFFLINE=1`/`--mode rpc`/`--no-extensions` + explicit `-e` plugin toggle/T3 env, provider + MCP `env_var` scrubbing, `public`-only `sheba-codex app-server`, and fail-closed Codex private-profile standalone `--no-daemon` / non-`--remote` admission).

**Independent Test**: Run `tests/test_shims.py` plus isolated `tests/test_host_evidence.py::test_pi_v01_launch` and `tests/test_host_evidence.py::test_codex_v01_launch`.

### Implementation for User Story 3

- [ ] T017 [P] [US3] Implement Pi launch projection (parsing `--cwd`, `--mode rpc`, `-e`, `--` boundaries, and exact standalone probes; setting `PI_OFFLINE=1`, authorized `PI_CODING_AGENT_DIR`, verbatim `--mode rpc`/caller `-e` preservation, and real single-plugin enable/disable via `--no-extensions` + explicit `-e <path>` for every enabled/kept extension) in `src/sheba/hosts/pi.py`
- [ ] T018 [P] [US3] Implement Codex subcommand- and backend-aware launch projection (parsing bare interactive, `app-server`, `daemon`, `remote-control`, `exec-server`, `exec`, `review`, `-C`/`--cd`, `--remote`, `--no-daemon`, `--profile`, `--model`, `-c`, `--` boundaries, and exact standalone probes; toggling plugins via `[plugins."<id>@<marketplace>"].enabled = true|false` rather than `--enable`/`--disable` feature flags; forbidding `--profile` on `app-server`; enforcing verified `public`-only `CODEX_HOME` and full `granted-projects` provider + MCP `env_var` scrubbing on `sheba-codex app-server` even from clone A; failing closed `exit 4` on `granted-projects` profiles for reused/remote daemons (`app-server`/`daemon`/`remote-control`/`exec-server`/`--remote`/unknown subcommands) and requiring `--remote` absent plus verified standalone non-reused backend (`--no-daemon` on verified `0.172.0` bare `codex` with isolated authorized `CODEX_HOME`, or verified standalone execution for `exec`/`review`) or per-thread authorization before admitting private profiles) in `src/sheba/hosts/codex.py`
- [ ] T019 [US3] Implement `export-bin` (pre-write syntax & collision checks across all 4 reserved names `sheba-pi`/`sheba-codex`/`sheba-dsh`/`sheba-agy` and all profile `shim_name`s `exit 2` with zero writes, zero-write/zero-dir/zero-lock `--dry-run`, pre-write marker + SHA-256 verification against `0600` `v1/shims.json` on refresh/`--prune` `exit 4` unless `--force`, `0700` zero-secret POSIX shims using `shlex.quote(sheba_bin)`, copy-ready expanded absolute paths, validating `ShimManifest.schema_version`, `ShimManifest.directories`, `ShimRecord.name`, `ShimRecord.host`, `ShimRecord.profile`, `ShimRecord.sha256`, and `ShimRecord.sheba_bin` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md)) and 4-step `_launch` (recursion/PATH-loop guard + trusted binary check `exit 2`/`5`, exact standalone `--version`/`-V`/`--help`/`-h` minimal-env `LC_ALL=C` passthrough before config/grant checks while routing mixed args through full resolution, adapter parsing + Phase 1/2 & fail-closed daemon/backend gate, and sanitized `os.execve` stripping `EffectiveResolution.env_vars_to_scrub` per [data-model.md](data-model.md) while preserving `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` and zero extra `stdout`) in `src/sheba/shims.py`
- [ ] T020 [US3] Wire `sheba export-bin` and `sheba _launch` subcommands plus shim freshness/status reporting in `check`/`doctor` per [cli-contract.md](contracts/cli-contract.md) in `src/sheba/cli.py`
- [ ] T021 [P] [US3] Implement `L0`/`L1` shim & launch test suite (all 4 reserved names + profile `shim_name` collision `exit 2`, `--dry-run` zero dir/lock/shim/manifest writes, marker + SHA-256 protection on refresh/`--prune` across multiple `--bin-dir` targets `exit 4`, `shlex.quote` single-quote paths, standalone minimal-env `LC_ALL=C` probes vs. mixed-arg non-probes, Pi `PI_OFFLINE=1` + `--mode rpc` + `-e` preservation + `--no-extensions`/explicit `-e` plugin toggle + `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` + zero stdout, normal-launch provider + MCP private `env_var` scrubbing with unauthorized-wins duplicate handling, `sheba-codex app-server` full private scrubbing, `codex-corp` fail-closed `exit 4` on `app-server`/`daemon`/`remote-control`/`exec-server`/`--remote`/unverified standalone vs. `--no-daemon` on verified bare `codex`, zero secrets in shims, and recursion loop `exit 2`) in `tests/test_shims.py`
- [ ] T022 [P] [US3] Implement isolated `L2` real-host launch & plugin enable/disable tests (`test_pi_v01_launch` using local fixture extension via inference-free `--mode rpc` `get_state` + `get_commands` asserting enabled vs. disabled plugin while preserving sibling extensions, T3 env, and zero stdout; `test_codex_v01_launch` covering local fixture marketplace plugin `[plugins."id@marketplace"].enabled` state + capability toggle, ONE live single-PID `sheba-codex app-server --stdio` started from clone A completing `initialize`/`initialized` -> `thread/start(cwd=A)` -> `thread/start(cwd=B)` + `config/read` + local plugin/skill listing + live child env check, and private-profile Codex admission failing closed on `app-server`/`--remote` while enforcing standalone `--no-daemon` or fail-closed on bare `codex`; logging `BLOCKED`/`unverified` when a host binary is absent) in `tests/test_host_evidence.py`

**Checkpoint**: Required `v0.1` launch feature set (US1 + US2 + US3) is functionally complete and independently verifiable.

---

## Phase 6: User Story 4 - Zero-Secret-Open & Safe Local Filesystem Boundaries (Priority: P2)

**Goal**: Prove dual-layer zero-secret-open (`open() == 0` up to `execve`) and filesystem/permission boundaries across all launch-gate `v0.1` commands (`check`, `doctor`, `init`, `grant`, `export-bin`, `_launch`).

**Independent Test**: Run `tests/test_secret_boundary.py` confirming both in-process CLI subprocess audit hook and `strace` positive controls fail on intentional canary opens while all launch-gate `v0.1` commands record zero canary opens and zero canary leaks across `stdout`, `stderr`, JSON, and exported shims.

### Implementation for User Story 4

- [ ] T023 [US4] Audit all `check`, `doctor`, `init`, `grant`, `export-bin`, `_launch`, and `hosts/*` code paths across `src/sheba/` to guarantee zero readable opens on credential/session paths up to `os.execve`, zero writes and zero lock files on `check`/`doctor`, strict `safeio` data-file opens (including trust/managed-policy reads extracting only verdict & source), and zero raw path/secret echoes in errors or outputs
- [ ] T024 [US4] Implement dual-layer `L1` secret & filesystem boundary test suite (installing Python `sys.addaudithook` inside the actual CLI subprocess AND running `strace -f -e trace=file,openat,openat2,execve` bounded up to target `execve` for `_launch`, with positive controls for both layers; asserting `open() == 0` on synthetic canary `auth.json` and `sessions/` AND zero canary leakage across `stdout`, `stderr`, JSON, and exported shims for `check`/`doctor`/`init`/`grant`/`export-bin`/`_launch`; rejecting `0644 host.toml`/wrong owner/non-`0700` config dir/plaintext key `exit 2`; verifying zero lock files on `check`/`doctor`; rejecting symlinks/hardlinks/`..`/non-regular files across config, state, native mixed config, and trust/managed-policy reads; logging `BLOCKED`/`unverified` if `strace` is unavailable) in `tests/test_secret_boundary.py`

**Checkpoint**: Full **Required `v0.1` Release Gate** (`test_config_visibility.py`, `test_shims.py`, `test_secret_boundary.py`, `test_host_evidence.py::test_pi_v01_launch`, `test_host_evidence.py::test_codex_v01_launch`) is verified independently of shared native-file write admission.

---

## Phase 7: User Story 5 - Capability-Gated Shared Native-File Sync & Recovery (Priority: P3)

**Goal**: Deliver independently capability-gated (`host@version x target`) byte-preserving native-file sync, pre-diff credential-ref guarding on ALL targets, Target B redacted-diff fallback, admitted shared/Git private-item fencing, 11-row `(B, C, D)` drift control, ledger-only `claim`/`claim --accept-current`/`release`, full in-lock re-read on BOTH `sync` and `recover`, and 4-boundary + 3-rule `recover`.

**Independent Test**: Run `tests/test_sync_recover.py` and the extended `sync`/`claim`/`release`/`recover` cases in `tests/test_secret_boundary.py` (offline `L0`/`L1`), plus per-target `tests/test_host_evidence.py::test_pi_settings_write_window` (`L2`), confirming Target A never vouches for Target B while admitted targets pass every drift, private-fence, endpoint-mismatch, and crash-recovery invariant.

### Implementation for User Story 5

- [ ] T025 [P] [US5] Implement strict RFC 8259 JSON tokenizer/span parser and byte-preserving JSON Pointer editor (rejecting JSONC, trailing commas, duplicate keys, non-object roots, and invalid RFC 6901 pointers with `exit 4`, keeping untouched formatting and unknown keys byte-for-byte intact) in `src/sheba/jsonedit.py`
- [ ] T026 [P] [US5] Implement the shared pre-diff native credential-reference projection guard (verifying every adapter-declared native auth leaf contains strictly an approved full `$VAR` or `${VAR}` ref -> `exit 4`, zero diff output on raw plaintext, invoked for both admitted and unadmitted targets before diff/baseline/write) and the shared/Git file private-item write fence (forbidding `granted-projects` items in `create`/`update` on `shared_host_config` or `git_tracked` targets -> `exit 4`) in `src/sheba/policy.py`
- [ ] T027 [US5] Implement `state.lock`, interoperable `0600` `v1/ledger.json` persistence validating `FieldBaseline.pointer`, `FieldBaseline.value_type`, `FieldBaseline.normalized_sha256`, `LedgerTarget.target_key`, `LedgerTarget.worktree_root`, `LedgerTarget.git_dir`, `LedgerTarget.relative_path`, `LedgerTarget.target_dev`, `LedgerTarget.target_ino`, `LedgerTarget.fields`, `LedgerTarget.pending`, `PendingIntent.txid`, `PendingIntent.parent_dev`, `PendingIntent.parent_ino`, `PendingIntent.pre_exists`, `PendingIntent.pre_dev`, `PendingIntent.pre_ino`, `PendingIntent.pre_digest`, `PendingIntent.expected_digest`, `PendingIntent.staged_dev`, `PendingIntent.staged_ino`, `PendingIntent.temp_name`, and `PendingIntent.next_fields` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md), 11-row `(B, C, D)` group-atomic decision engine (`noop` zero writes), inode-replacement & lost-ledger invalidation (`needs_claim`, `exit 4`) vs. corrupt ledger (`exit 6`), ledger-only `claim`/`claim --accept-current` (Row 9 only; Row 8 `drifted` -> `exit 4`)/`release` (all exiting `4` when `pending` exists), 4-boundary atomic staging (`.sheba-tmp-<key8>-<txid>`, zero `.bak.*`), and full in-lock re-read + active write-window 3-rule `recover` (Boundaries 1 & 4 no-ops; Rule 1/2/3 preserving disk, old `B`, and `pending` on conflict or grant/`models.json` drift -> `exit 4`) in `src/sheba/state.py`
- [ ] T028 [US5] Integrate per-`host@version x target` write-admission gating (`WriteTargetAdmission.admitted` per [data-model.md](data-model.md)), multi-instance same-provider different-endpoint detection across affected `models.json`, and Pi `.pi/settings.json` (`/defaultProvider`, `/defaultModel`) sync hooks in `src/sheba/hosts/pi.py`, and wire `claim`, `release`, `sync` (exact 6-step order from [cli-contract.md](contracts/cli-contract.md): pre-diff cred-ref guard -> unadmitted Target B redacted diff + native guidance `exit 4` -> admitted shared/Git private-item fence -> TTY/`--yes` for planned writes only while `noop` exits `0` -> per-op write window + `state.lock` full re-read -> 11-row atomic commit), and `recover` in `src/sheba/cli.py`
- [ ] T029 [P] [US5] Implement `L0`/`L1` sync & recovery test suite (Target A never vouching for Target B, pre-diff cred-ref guard on Target A and Target B returning `exit 4` with zero diff on raw plaintext, Target B with valid cred refs and private `D` still outputting redacted diff + native guidance `exit 4` zero writes, shared/Git private write fence blocking `granted-projects` on admitted `create`/`update`, all 11 `(B, C, D)` rows, byte-preserving JSON edits & JSONC/duplicate-key `exit 4`, multi-instance endpoint block, non-TTY `noop` `exit 0` without `--yes` vs. non-TTY planned writes `exit 4`, in-lock re-read aborts on BOTH `sync` and `recover` including grant or affected `models.json` changes during `recover` -> `exit 4` preserving `pending` & old `B`, ledger-only `claim`/`claim --accept-current`/`release` blocked by `pending`, inode-replacement & lost-ledger invalidation vs. corrupt ledger `exit 6`, all 4 crash boundaries + 3-rule `recover` including recreated parent dir & same-digest new inode halt, unknown `.sheba-tmp-*` preserved, zero `.bak.*` litter) in `tests/test_sync_recover.py`
- [ ] T030 [P] [US5] Extend dual-layer `L1` zero-secret-open & canary-leakage coverage in `tests/test_secret_boundary.py` to cover `sheba claim`, `sheba release`, `sheba sync`, and `sheba recover`
- [ ] T031 [P] [US5] Implement per-target `L2` write-window verification test (`test_pi_settings_write_window`, verifying both exclusive write-window proof and one real state-changing write against isolated Pi, logging `BLOCKED`/`unverified` when unavailable and never vouching for any other target) in `tests/test_host_evidence.py`

**Checkpoint**: Capability-gated shared native-file sync and deterministic recovery are independently verified per `host@version x target`.

---

## Phase 8: Polish & Cross-Cutting Verification

**Purpose**: Final static quality checks, offline prebuilt wheel verification, user-facing doc alignment, and repository guardrails.

- [ ] T032 Run `uv run --frozen --offline ruff format --check .`, `uv run --frozen --offline ruff check .`, and all `L0`/`L1`/`L2` `pytest` suites (`tests/test_config_visibility.py`, `tests/test_shims.py`, `tests/test_secret_boundary.py`, `tests/test_sync_recover.py`, `tests/test_host_evidence.py`) over `src/sheba/` per [quickstart.md](quickstart.md), recording exact execution statuses (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) strictly separate from capability states (`passed`/`failed`/`unmet`/`unverified`)
- [ ] T033 [P] Verify prebuilt pure-Python wheel build (`uv build --wheel --out-dir dist`) and offline no-sudo install (`uv pip install --offline --no-build --no-deps`) in a clean temporary venv per [quickstart.md](quickstart.md) (`pyproject.toml`, `uv.lock`)
- [ ] T034 Update user-facing status notes in [README.md](../../README.md) and [README.zh-CN.md](../../README.zh-CN.md) once the `v0.1` release gate passes (keeping any blocked/unverified capabilities honestly labeled), then run final `.githooks/pre-commit`, `.githooks/commit-msg`, `git diff --check`, and locked `PYTHONWARNINGS=error uv run --no-project --locked --no-build --script .github/scripts/verify_repo.py` (`pull_request` and `push`)

---

## Dependencies & Execution Order

### Phase Dependencies
- **Phase 1 (Setup)** -> **Phase 2 (Foundational)** -> **Phases 3–7 (User Stories)** -> **Phase 8 (Polish)**.
- **US1 (P1)** -> **US2 (P1)** -> **US3 (P1)** -> **US4 (P2)** form the **Required `v0.1` Launch Release Gate**.
- **US5 (P3)** depends on Phase 2 + US2 (config/grants) + US4 (`tests/test_secret_boundary.py` base harness) and is **capability-gated per `host@version x target`** so an unverified shared-file write window never stalls `v0.1` launch delivery.

### User Story Dependencies
- **US1 (P1)**: Starts immediately after Phase 2 (`T004`–`T007`); no dependency on other user stories.
- **US2 (P1)**: Starts after Phase 2; extends `cli.py` and `tests/test_config_visibility.py` after US1 (`T010`–`T011`).
- **US3 (P1)**: Starts after US2 (`T014` policy & `T015` CLI foundation).
- **US4 (P2)**: Audits and verifies all launch-gate commands once US1–US3 (`T020`) are complete.
- **US5 (P3)**: `T025` (`jsonedit.py`) can start after Phase 2; `T026`–`T028` build on US2 (`policy.py`/`cli.py`); `T030` extends `tests/test_secret_boundary.py` after US4 (`T024`).

### Parallel Execution Examples

```text
# Phase 2 (after T004 types.py):
T005 [P] src/sheba/safeio.py
T006 [P] src/sheba/hosts/base.py & src/sheba/hosts/__init__.py
# then T007 src/sheba/git_identity.py (depends on T005 safeio.py)

# Phase 3 (US1):
T008 [P] [US1] src/sheba/hosts/pi.py (read-only observer)
T009 [P] [US1] src/sheba/hosts/codex.py (read-only observer)

# Phase 4 (US2):
T012 [P] [US2] src/sheba/tomledit.py
T013 [P] [US2] src/sheba/config.py

# Phase 5 (US3):
T017 [P] [US3] src/sheba/hosts/pi.py (launch projection)
T018 [P] [US3] src/sheba/hosts/codex.py (launch projection)
# and after T020 cli.py:
T021 [P] [US3] tests/test_shims.py
T022 [P] [US3] tests/test_host_evidence.py

# Phase 7 (US5):
T025 [P] [US5] src/sheba/jsonedit.py
T026 [P] [US5] src/sheba/policy.py (pre-diff cred-ref guard & shared-file private fence)
# and after T028 cli.py:
T029 [P] [US5] tests/test_sync_recover.py
T030 [P] [US5] tests/test_secret_boundary.py (sync/claim/release/recover audit extension)
T031 [P] [US5] tests/test_host_evidence.py (test_pi_settings_write_window)
```

### Implementation Strategy
- **MVP First (User Story 1)**: Complete Phase 1 + Phase 2 + Phase 3 (`T001`–`T011`) -> independently runnable zero-config `check`/`doctor` + `init`.
- **Required `v0.1` Release Gate**: Complete MVP + Phase 4 (**US2**) + Phase 5 (**US3**) + Phase 6 (**US4**) (`T012`–`T024`) + Phase 8 (`T032`–`T034`).
- **Capability-Gated Extension**: Complete Phase 7 (**US5**, `T025`–`T031`) independently per `host@version x target`.
