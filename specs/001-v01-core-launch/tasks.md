# Tasks: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Input**: Design documents from `specs/001-v01-core-launch/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [config-schema.md](contracts/config-schema.md), [cli-contract.md](contracts/cli-contract.md), [quickstart.md](quickstart.md)

**Tests**: Included explicitly because [ROADMAP.md](../../ROADMAP.md) and [spec.md](spec.md) mandate `L0`/`L1`/`L2` exit-gate suites (`test_config_visibility.py`, `test_shims.py`, `test_secret_boundary.py`, `test_sync_recover.py`, `test_host_evidence.py`).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`–`[US5]`) for user story phases only
- Exact file paths included in every task

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Initialize Python 3.12+ package layout, offline lockfile, linter/formatter, and shared test harness.

- [ ] T001 Create `pyproject.toml` (Python `>=3.12`, zero runtime dependencies, `sheba` console script entrypoint, `ruff` & `pytest` dev dependencies) and lock `uv.lock` via `uv lock` at repository root
- [ ] T002 Create package skeleton `src/sheba/__init__.py`, `src/sheba/__main__.py`, and `src/sheba/hosts/__init__.py`
- [ ] T003 [P] Create shared hermetic test fixtures (isolated `HOME`/`XDG`, temporary Git repos/worktrees, fake host binaries, synthetic canary files) in `tests/conftest.py`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core types, safe local I/O primitives, Git clone/worktree identity verification, and host adapter protocol required by all user stories.

**⚠️ CRITICAL**: Complete Phase 2 before starting any user story phase.

- [ ] T004 Implement core enumerations (`ExitCode`, `Visibility`, `SourceLayer`, `HostId`, `ExecutionStatus`, `CapabilityState`, `ArgPrecedence`, `FieldDecisionState`), redacted error types, and dataclasses per [data-model.md](data-model.md) in `src/sheba/types.py`
- [ ] T005 [P] Implement safe local I/O primitives (`dir_fd`, `O_NOFOLLOW`, `O_CLOEXEC`, `lstat`/`fstat`, `uid == euid` + `0600`/`0700` checks, `st_nlink == 1`, `PathError` redaction, atomic `.sheba-tmp-*` + `fsync` + `os.replace`, non-blocking `flock` with `LockBusy`/`Conflict`) in `src/sheba/safeio.py`
- [ ] T006 [P] Implement Git `common-dir` resolution, safe `<common-dir>/sheba-clone-id` I/O, and reverse `gitdir` back-pointer verification populating `WorktreeIdentity.worktree_root`, `WorktreeIdentity.is_linked_worktree`, `WorktreeIdentity.common_dir_realpath`, `WorktreeIdentity.common_dir_dev`, `WorktreeIdentity.common_dir_ino`, and `WorktreeIdentity.reverse_gitdir_valid` per [data-model.md](data-model.md) in `src/sheba/git_identity.py`
- [ ] T007 [P] Define `HostAdapter` protocol, capability matrix types, subcommand metadata, and adapter registry in `src/sheba/hosts/base.py` and `src/sheba/hosts/__init__.py`

**Checkpoint**: Foundation ready — user stories can now proceed in priority order (or in parallel across distinct modules).

---

## Phase 3: User Story 1 - Zero-Config Inspection, Readiness & Minimal Scaffolding (Priority: P1) 🎯 MVP

**Goal**: Deliver zero-write, zero-lock `sheba check` / `sheba doctor` (with `--evidence -` and `next_action`) plus non-destructive `sheba init`.

**Independent Test**: Run `sheba check --json`, `sheba doctor --json`, and `sheba init` in a fresh repo with no Sheba config and confirm zero writes, zero lock files, accurate `Declared`/`On-Disk`/`readiness`/`Runtime Observed`/`next_action`, and byte-for-byte preservation on repeated `sheba init`.

### Implementation for User Story 1

- [ ] T008 [P] [US1] Implement read-only Pi native observation (`.pi/settings.json`, `PI_CODING_AGENT_DIR`, host binary/version check, trust metadata verdict, policy ceiling detection) in `src/sheba/hosts/pi.py`
- [ ] T009 [P] [US1] Implement read-only Codex native observation (`CODEX_HOME`, `config.toml`, `[projects]` trust, observable managed policy files, host binary/version check) in `src/sheba/hosts/codex.py`
- [ ] T010 [US1] Implement `sheba check` / `sheba doctor` zero-write report builder (separating `Declared`, `On-Disk` + zero-secret readiness without echoing values, `Runtime Observed` + `--evidence -` parser, blockers, and one `next_action` per [cli-contract.md](contracts/cli-contract.md)) and non-destructive `sheba init` in `src/sheba/cli.py`
- [ ] T011 [US1] Add zero-config `check`/`doctor` (zero writes, zero lock files, `--evidence -`, `next_action`) and non-destructive `init` tests in `tests/test_config_visibility.py`

**Checkpoint**: User Story 1 is independently runnable and testable as a Day-1 read-only diagnostic MVP.

---

## Phase 4: User Story 2 - Three-Tier Config, Visibility Policies & Copy-Safe Clone Grants (Priority: P1)

**Goal**: Deliver closed-schema 3-layer config loading, Phase 1 provenance merge, Phase 2 Final-State Authorization Gate on final `cwd`/args, and copy-safe `sheba grant` / `sheba grant --revoke`.

**Independent Test**: Verify 3-layer merge order, redacted `local.line.X.column.Y` parse errors, privilege-escalation exit `2`, omitted `visibility` fail-closed exit `4`, linked-worktree grant inheritance vs. copied main clone & copied linked worktree exit `4`, and explicit `--cwd`/`-C` denial.

### Implementation for User Story 2

- [ ] T012 [US2] Implement closed-schema TOML loaders (`global/config.toml`, `0600` `host.toml` with `local.line.X.column.Y` redaction, untrusted `<worktree>/sheba.toml` privilege rejection) validating `ModelTemplate.id`, `ModelTemplate.remote_id`, `ModelTemplate.context_window`, `ModelTemplate.max_output_tokens`, `ModelTemplate.reasoning_efforts`, `ProviderRoute.id`, `ProviderRoute.protocol`, `ProviderRoute.auth_kind`, `ProviderRoute.base_url`, `ProviderRoute.allowed_origins`, `ProviderRoute.env_var`, `ProviderRoute.visibility`, `ProviderRoute.hosts`, `ModelBinding.id`, `ModelBinding.template`, `ModelBinding.remote_id`, `ModelBinding.provider`, `ModelBinding.native_compat`, `PluginDeclaration.id`, `PluginDeclaration.host`, `PluginDeclaration.native_ref`, `PluginDeclaration.visibility`, `PluginDeclaration.enabled_by_default`, `ProfileConfig.name`, `ProfileConfig.host`, `ProfileConfig.shim_name`, `ProfileConfig.default_model`, `ProfileConfig.plugins_enable`, `ProfileConfig.plugins_disable`, `ProfileConfig.arg_precedence`, `ProfileConfig.instance_id`, `ProjectConfig.schema_version`, `ProjectConfig.default_host`, `ProjectConfig.default_profile`, `ProjectConfig.default_model`, `ProjectConfig.hosts`, `CloneGrant.clone_id`, `CloneGrant.common_dir_realpath`, `CloneGrant.common_dir_dev`, `CloneGrant.common_dir_ino`, `CloneGrant.granted_at`, and `CloneGrant.scopes` per [data-model.md](data-model.md) and [config-schema.md](contracts/config-schema.md) in `src/sheba/config.py`
- [ ] T013 [US2] Implement Phase 1 preference merge with `ProvenanceField.value`, `ProvenanceField.source_layer`, and `ProvenanceField.source_label`, plus Phase 2 Final-State Authorization Gate populating `EffectiveResolution.effective_cwd`, `EffectiveResolution.host`, `EffectiveResolution.subcommand`, `EffectiveResolution.provider`, `EffectiveResolution.model`, `EffectiveResolution.plugins_enabled`, `EffectiveResolution.plugins_disabled`, `EffectiveResolution.authorization_verdict`, `EffectiveResolution.denial_reason`, and `EffectiveResolution.recovery_hint` per [data-model.md](data-model.md), alongside unauthorized private `env_var` scrub-set computation and `grant`/`grant --revoke` mutations in `src/sheba/policy.py`
- [ ] T014 [US2] Wire 3-layer config loading into `sheba check`/`doctor` and implement `sheba grant` / `sheba grant --revoke` CLI subcommands (emitting actionable copied-linked-worktree recovery guidance) in `src/sheba/cli.py`
- [ ] T015 [US2] Expand `tests/test_config_visibility.py` to cover 3-layer precedence/provenance, `model_templates -> providers -> host compat`, redacted `host.toml` parse coords, privilege-escalation exit `2`, omitted `visibility` fail-closed exit `4`, linked-worktree grant sharing, copied main `.git` clone exit `4`, copied linked worktree (`cp -a wt1 wt1_copy`) exit `4`, `grant --revoke`, and final `--cwd`/`-C` enforcement

**Checkpoint**: User Stories 1 and 2 together provide complete 3-layer config, visibility, copy-safe grants, and diagnostics.

---

## Phase 5: User Story 3 - T3 Code Exported Launchers & Safe Host Launch (Priority: P1)

**Goal**: Deliver `sheba export-bin` (default + profile shims, collision checks, `v1/shims.json` SHA-256 digests, copy-ready absolute paths) and `sheba _launch` (4-step order, minimal-env probes, Pi `--mode rpc`/T3 env/plugin toggle, private `env_var` scrubbing, and fail-closed `public`-only `codex app-server`).

**Independent Test**: Run `tests/test_shims.py` plus isolated `tests/test_host_evidence.py::test_pi_v01_launch` and `tests/test_host_evidence.py::test_codex_v01_launch`.

### Implementation for User Story 3

- [ ] T016 [P] [US3] Implement Pi launch projection (`PI_OFFLINE=1`, `PI_CODING_AGENT_DIR`, `--mode rpc` & extension arg preservation, launch-time plugin enable/disable, standalone probe detection, effective `cwd` extraction) in `src/sheba/hosts/pi.py`
- [ ] T017 [P] [US3] Implement Codex subcommand-aware launch projection (`CODEX_HOME`, `-C`/`--cd` extraction, plugin/feature `--enable`/`--disable` toggle, forbidding `--profile` on `app-server`, enforcing Fail-Closed Daemon Rule `public`-only on `sheba-codex app-server` and exit `4` on `granted-projects` profiles) in `src/sheba/hosts/codex.py`
- [ ] T018 [US3] Implement `export-bin` (pre-write reserved/alias collision rejection `exit 2`, `0700` zero-secret POSIX wrapper generation, `--dry-run`/`--prune`/`--force`, copy-ready absolute paths, validating `ShimManifest.schema_version`, `ShimManifest.bin_dir`, `ShimManifest.shims`, `ShimRecord.name`, `ShimRecord.host`, `ShimRecord.profile`, `ShimRecord.sha256`, and `ShimRecord.sheba_bin` per [data-model.md](data-model.md)) and 4-step `_launch` (recursion guard, `LC_ALL=C` minimal-env probes, Phase 2 final-`cwd` auth, private `env_var` scrubbing while preserving `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN`, zero extra stdout, `os.execve`) in `src/sheba/shims.py`
- [ ] T019 [US3] Wire `sheba export-bin` and `sheba _launch` subcommands plus shim freshness/status reporting in `check`/`doctor` in `src/sheba/cli.py`
- [ ] T020 [P] [US3] Implement full `L0`/`L1` shim test suite (collisions, SHA-256 digest protection on refresh/`--prune`, minimal-env `--version`/`--help` from ungranted dir, Pi `--mode rpc` + extension args + synthetic `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` + zero stdout, recursion guard, Codex `app-server` private env scrubbing + sequential clone A/B `public`-only + `codex-corp app-server` exit `4`, zero secrets in shims) in `tests/test_shims.py`
- [ ] T021 [P] [US3] Implement isolated `L2` real-host launch & plugin enable/disable tests (`test_pi_v01_launch`, `test_codex_v01_launch`, including Codex `--print-startup-config` & sequential clone A/B on the same started `sheba-codex app-server`, logging `BLOCKED`/`unverified` when a host binary is absent) in `tests/test_host_evidence.py`

**Checkpoint**: Required `v0.1` release gate (US1 + US2 + US3) is functionally complete and independently verifiable.

---

## Phase 6: User Story 4 - Zero-Secret-Open & Safe Local Filesystem Boundaries (Priority: P2)

**Goal**: Prove dual-layer zero-secret-open (`open() == 0` up to `execve`) and filesystem/permission boundaries across all `v0.1` commands.

**Independent Test**: Run `tests/test_secret_boundary.py` confirming both Python audit hook and `strace` positive controls fail on intentional canary opens while all real `v0.1` commands record zero canary opens.

### Implementation for User Story 4

- [ ] T022 [US4] Audit all `check`, `doctor`, `init`, `grant`, `export-bin`, `_launch`, and `hosts/*` code paths to guarantee zero readable opens on credential/session paths, zero lock files during `check`/`doctor`, and strict `safeio` usage across `src/sheba/`
- [ ] T023 [US4] Implement dual-layer `L1` secret & filesystem boundary test suite (Python `sys.addaudithook` + `strace` with positive controls bounded up to `execve`, `0644 host.toml` and non-`0700` config dir exit `2`, symlink/hardlink/`..`/non-regular file rejection, zero lock files on `check`/`doctor`) in `tests/test_secret_boundary.py`

**Checkpoint**: Full `v0.1` launch & security release gate (`test_config_visibility.py`, `test_shims.py`, `test_secret_boundary.py`, `test_host_evidence.py::test_*_v01_launch`) is verified.

---

## Phase 7: User Story 5 - Capability-Gated Shared Native-File Sync & Recovery (Priority: P3)

**Goal**: Deliver safe byte-preserving native-file sync, 11-state `(B, C, D)` drift protection, credential-reference projection guard, ledger-only `claim`/`release`, and 3-rule `recover`, strictly gated per `host@version x target`.

**Independent Test**: Run `tests/test_sync_recover.py` (offline `L0`/`L1`) plus per-target `tests/test_host_evidence.py::test_<host>_<target>_write_window` (`L2`) confirming unverified targets remain read-only while write-admitted targets pass every drift, endpoint-mismatch, and crash-recovery invariant.

### Implementation for User Story 5

- [ ] T024 [P] [US5] Implement strict RFC 8259 JSON tokenizer/span parser, byte-preserving JSON Pointer editor (rejecting JSONC, trailing commas, duplicate keys, non-object roots with `exit 4`), and adapter-declared native credential-reference projection guard (`$VAR`/`${VAR}` only) in `src/sheba/jsonedit.py`
- [ ] T025 [US5] Implement `state.lock`, `v1/ledger.json` persistence validating `LedgerTarget.target_key`, `LedgerTarget.target_dev`, `LedgerTarget.target_ino`, `LedgerTarget.fields`, `LedgerTarget.pending`, `PendingIntent.txid`, `PendingIntent.parent_dev`, `PendingIntent.parent_ino`, `PendingIntent.pre_exists`, `PendingIntent.pre_dev`, `PendingIntent.pre_ino`, `PendingIntent.pre_digest`, `PendingIntent.expected_digest`, `PendingIntent.staged_dev`, `PendingIntent.staged_ino`, `PendingIntent.temp_name`, and `PendingIntent.next_fields` per [data-model.md](data-model.md), 11-state `(B, C, D)` decision table, inode-replacement invalidation, ledger-only `claim`/`claim --accept-current`/`release` (refusing unresolved `pending`), 4-step atomic commit, and 3-rule `recover` in `src/sheba/state.py`
- [ ] T026 [US5] Integrate capability-gated shared target write-window check (version `L2` eligibility + per-operation window verification + in-lock re-read + multi-instance same-provider different-endpoint block) for Pi `.pi/settings.json` (`/defaultProvider` + `/defaultModel`) in `src/sheba/hosts/pi.py` and wire `claim`, `release`, `sync`, and `recover` in `src/sheba/cli.py`
- [ ] T027 [P] [US5] Implement comprehensive `L0`/`L1` sync & recovery test suite (all 11 `(B, C, D)` states, sibling drift block, `drifted` rejecting `--accept-current`, credential-ref guard, byte-preserving JSON edits, multi-instance endpoint block, unverified write-window read-only fallback, active window & in-lock re-read abort, ledger-only `claim`/`release` blocked by `pending`, inode-replacement & lost-ledger invalidation, 4-boundary crash + 3-rule `recover` including recreated parent dir and same-digest new inode halt, unknown `.sheba-tmp-*` preserved, zero `.bak.*` litter) in `tests/test_sync_recover.py`
- [ ] T028 [P] [US5] Add per-target `L2` write-window verification test skeleton (`test_pi_settings_write_window`, logging `BLOCKED`/`unverified` when isolated Pi binary or write-window evidence is unavailable) in `tests/test_host_evidence.py`

**Checkpoint**: Capability-gated shared native-file sync and deterministic recovery are independently verified per `host@version x target`.

---

## Phase 8: Polish & Cross-Cutting Verification

**Purpose**: Final static quality checks, repository guardrail validation, and end-to-end quickstart verification.

- [ ] T029 Run `uv run --frozen --offline ruff format --check .`, `uv run --frozen --offline ruff check .`, and all `L0`/`L1`/`L2` `pytest` suites per [quickstart.md](quickstart.md), recording exact execution statuses (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) separately from capability states (`passed`/`failed`/`unmet`/`unverified`)
- [ ] T030 [P] Verify clean wheel build (`uv build`), offline install check, `.githooks/pre-commit`, `.githooks/commit-msg`, and locked `PYTHONWARNINGS=error uv run --no-project --locked --no-build --script .github/scripts/verify_repo.py`
- [ ] T031 [P] Update user-facing status notes in [README.md](../../README.md) and [README.zh-CN.md](../../README.zh-CN.md) once `v0.1` release gate passes

---

## Dependencies & Execution Order

### Phase Dependencies
- **Phase 1 (Setup)** -> **Phase 2 (Foundational)** -> **Phases 3–7 (User Stories)** -> **Phase 8 (Polish)**.
- **US1 (P1)** -> **US2 (P1)** -> **US3 (P1)** -> **US4 (P2)** form the **Required `v0.1` Release Gate**.
- **US5 (P3)** depends on Phase 2 + US2 (config/grants) and is **capability-gated per `host@version x target`** so an unverified native write window never stalls `v0.1` launch delivery.

### Parallel Opportunities
- Phase 2: `T005` (`safeio.py`), `T006` (`git_identity.py`), and `T007` (`hosts/base.py`) can run in parallel after `T004` (`types.py`).
- Phase 3 (US1): `T008` (`hosts/pi.py`) and `T009` (`hosts/codex.py`) read-only observers can run in parallel.
- Phase 5 (US3): `T016` (`hosts/pi.py` launch) and `T017` (`hosts/codex.py` launch) can run in parallel; `T020` (`test_shims.py`) and `T021` (`test_host_evidence.py`) can run in parallel once `T019` lands.
- Phase 7 (US5): `T024` (`jsonedit.py`) can run in parallel with earlier stories after Phase 2; `T027` and `T028` can run in parallel after `T026`.

### Suggested MVP Scope
- **First runnable milestone (MVP)**: Phase 1 + Phase 2 + Phase 3 (**US1**: zero-config `check`/`doctor` + non-destructive `init`).
- **Required `v0.1` Release Gate**: MVP + Phase 4 (**US2**) + Phase 5 (**US3**) + Phase 6 (**US4**).
- **Capability-Gated Extension**: Phase 7 (**US5**) admitted independently per `host@version x target`.
