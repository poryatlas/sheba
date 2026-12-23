---
description: "Daily presets and smart approval delivery tasks for the v0.3 supplement"
---

# Tasks: Daily presets and smart approval

**Input**: [Implementation plan](plan.md) and [seven user stories](spec.md) in `specs/004-v03-daily-presets/`.

**Prerequisites**: [Research](research.md), [data model](data-model.md), [CLI](contracts/cli-contract.md), [launch](contracts/launch.md), [approval](contracts/approval.md), [validation guide](quickstart.md) and [constitution](../../.specify/memory/constitution.md).

**Tests**: The specification requires independent acceptance tests. Write the contract and failure cases first. Observe the expected failure for missing behavior with synthetic fixtures before implementation. Record missing native prerequisites as `BLOCKED / unverified`. Never manufacture a passing admission to run a test.

**Organization**: P1 delivers a reversible manual Pi entry. P2 adds worktree consent and separate Pi and DSH decisions. P3 evaluates each additional experience independently. FR-032 applies to every phase. The existing release, native write gates and v0.4 scope stay unchanged. OMP is out of scope.

## Format: `[ID] [P?] [Story] Description`

- Each ID identifies one checkable change. `[USn]` maps to the matching story. Adjacent `[P]` tasks within one subsection can run together once earlier prerequisites are met.
- [Field references](data-model.md#field-references) identify the canonical constraints for each implementing task. Keep one writer per file. For tests in the same file across phases, integrate the earlier changes first.

## Path conventions

Paths are repository-relative. Use Python 3.12+ and the existing standard library core. The first-party Pi display is TypeScript loaded by the native host. All trials use disposable roots, synthetic data and approved artifacts. Keep local packages, temporary evidence and runtime state outside Git.

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Establish the baseline and a repeatable test environment.

- [X] T001 Run the focused baseline in `specs/004-v03-daily-presets/quickstart.md` against the prepared checkout. Record the revision, Python version, selected tests and any pre-existing failures separately from new evidence.
- [X] T002 [P] Initialize `src/sheba/presets/__init__.py` and expose a package resource locator for the catalog with no import-time discovery, I/O or extra runtime dependencies.
- [X] T003 [P] Extend `tests/conftest.py` with two independent HOME/XDG layouts, a shared Machine file with alternate state roots, main and linked worktrees, separate coding and review sinks, fake executables and independent file, process and effect counters.

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Provide common safe records, qualification checks and a pure selection path before any story starts.

- [X] T004 [P] Add record, directory and inventory rejection tests to `tests/test_presets.py` covering invalid encodings, duplicate keys, malformed types, path aliases, changed identities, unsupported dependencies and missing release evidence. Reject a manual result from a different recipe revision even with identical components. Reject a manual-only record as proof of smart behavior.
- [X] T005 [P] Add audit and OS-tracer fixtures with separate positive controls to `tests/test_secret_boundary.py`. Bound the observation at successful exec and exercise redaction with synthetic protected paths, addresses, comments and tool data.
- [X] T006 Implement bounded, closed record codecs, ID and digest validation, atomic replacement and read-only lookup in `src/sheba/presets/store.py` using `src/sheba/safeio.py`. Enforce [`Record.schema_version`](data-model.md#roots-and-invariants), [`DirectoryIdentity.path`, `DirectoryIdentity.device`, `DirectoryIdentity.inode`](data-model.md#roots-and-invariants) and [`FileIdentity.path`, `FileIdentity.device`, `FileIdentity.inode`, `FileIdentity.digest`, `FileIdentity.owner`, `FileIdentity.type`, `FileIdentity.mode`](data-model.md#roots-and-invariants) on authorized roots and reject unsafe overlap.
- [X] T007 Implement the portable catalog parser and revision selection in `src/sheba/presets/inventory.py` for [`RecipeRevision.name`, `RecipeRevision.revision`, `RecipeRevision.host`, `RecipeRevision.entry_kind`, `RecipeRevision.allowed_modes`, `RecipeRevision.default_mode`, `RecipeRevision.required_roles`, `RecipeRevision.compatible_manifests`, `RecipeRevision.restrictions`, `RecipeRevision.ui_policy`](data-model.md#recipe-and-component-manifest). Separate candidates from qualified choices.
- [X] T008 Validate platform and dependency compatibility in `src/sheba/presets/inventory.py` against [`ComponentManifest.host_version`, `ComponentManifest.artifact_digest`, `ComponentManifest.platform`, `ComponentManifest.architecture`, `ComponentManifest.runtime`, `ComponentManifest.loader`, `ComponentManifest.names`, `ComponentManifest.versions`, `ComponentManifest.entry_points`, `ComponentManifest.dependency_tree`, `ComponentManifest.peers`, `ComponentManifest.allowed_modes`, `ComponentManifest.notices`, `ComponentManifest.rule_digest`](data-model.md#recipe-and-component-manifest). Verify release metadata independently of the supplied source tree. Validate review limits for future smart manifests using [`ComponentManifest.allowed_actions`, `ComponentManifest.fields`, `ComponentManifest.deadline`, `ComponentManifest.per_turn_limit`, `ComponentManifest.fallback`](data-model.md#recipe-and-component-manifest).
- [X] T009 Build the reusable qualification checks in `src/sheba/hosts/base.py` using [`QualificationEvidence.recipe_revision`, `QualificationEvidence.mode`, `QualificationEvidence.host`, `QualificationEvidence.version`, `QualificationEvidence.artifact`, `QualificationEvidence.platform`, `QualificationEvidence.components`, `QualificationEvidence.rules`, `QualificationEvidence.instance_type`, `QualificationEvidence.entry`, `QualificationEvidence.scope`, `QualificationEvidence.capability`, `QualificationEvidence.tier`, `QualificationEvidence.date`, `QualificationEvidence.trial`](data-model.md#consent-decisions-and-evidence). Match shared inputs to the manual baseline of the same recipe revision. Keep terminal, orchestrator, resource and native write decisions distinct. Require fresh official stable artifact identification per OS and architecture at evaluation time.
- [X] T010 Extend redacted qualification reporting in `src/sheba/hosts/base.py` for [`QualificationEvidence.test_status`, `QualificationEvidence.capability_state`, `QualificationEvidence.observations`, `QualificationEvidence.requested_reviewer`, `QualificationEvidence.observed_reviewer`, `QualificationEvidence.counts`, `QualificationEvidence.cost`, `QualificationEvidence.latency`](data-model.md#consent-decisions-and-evidence). Keep the v1 evidence input closed and separate execution outcomes from capability states at every tier.
- [X] T011 Factor side-effect-free resolution into `src/sheba/presets/planning.py` from `src/sheba/policy.py` and `src/sheba/shims.py`. Share final directory, argument, visibility, transitive dependency and endpoint checks without invoking a host, acquiring locks or creating projections.
- [X] T012 Implement a common admission check for the host-owned decision fields [`PendingDecision.session`, `PendingDecision.turn`, `PendingDecision.request`, `PendingDecision.cwd`, `PendingDecision.tool`, `PendingDecision.arguments`, `PendingDecision.targets`, `PendingDecision.instructions`, `PendingDecision.policy`, `PendingDecision.expiry`, `PendingDecision.route`](data-model.md#consent-decisions-and-evidence) in `src/sheba/hosts/base.py`. Require public evidence of final action binding and single consumption for each claimed operation. Use synthetic identities for the test oracle in `tests/conftest.py`. Keep live decisions in the host.

**Checkpoint**: Run the new record and audit fixture tests plus the baseline. A read-only snapshot works without state directories. An unsupported tuple stays unavailable. No existing shim, grant or write admission changes.

## Phase 3: User Story 1 - Prepare a daily entry on two machines (Priority: P1)

**Goal**: Prepare and inspect one named revision offline, preserving machine-specific choices. Covers FR-001–FR-008, SC-001 and SC-002.

**Independent Test**: Follow [P1 A](quickstart.md#a-preview-and-approval) on two fixture machines. Decline once, accept distinct local bindings, repeat and run both named launchers against instrumented hosts. Compare selected models, project markers, bytes, timestamps and PATH warnings.

### Tests for User Story 1

- [X] T013 [P] [US1] Test `preset apply`, `check --preset` and `doctor --preset` in `tests/test_presets.py` against the [CLI contract](contracts/cli-contract.md). Cover malformed and conflicting options, missing inputs, refusal, EOF, no-op, stale automation digest, non-actionable policy or consent previews, drift, JSON envelopes and semantic exits.
- [X] T014 [P] [US1] Exercise the [publication and handoff contract](contracts/launch.md) in `tests/test_shims.py` with two fake hosts, independent executable locations, name and alias conflicts, a shadowed PATH, transient profiles, minimal probes and exact literal arguments. Race a private manual handoff with revocation from another state root in both orders. Check public operation and refusal of private handoff without coordination.
- [X] T015 [P] [US1] Add parity tests to `tests/test_config_visibility.py` for public preparation despite directory denial, private choices, project and clone override references, ambiguous instances and changed final directories. Compare identical non-default argument vectors directly in planning and handoff.
- [X] T016 [P] [US1] Prove preview, diagnostics and declined or unchanged preparation inert in `tests/test_secret_boundary.py`. Observe files, lock creation, host starts, network and secrets. Exercise empty-cache offline import, missing notices, altered content and unsupported peers.

### Implementation for User Story 1

- [X] T017 [US1] Define the portable manual recipe in `src/sheba/presets/catalog/pi-lite.json` and implement verified local import and reuse in `src/sheba/presets/inventory.py` for [`ComponentObject.path`, `ComponentObject.type`, `ComponentObject.byte_count`, `ComponentObject.executable`, `ComponentObject.digest`, `ComponentObject.tree_digest`](data-model.md#recipe-and-component-manifest). Compare the complete inventory on import and launch. Preserve notices, reject a duplicate SDK and never invoke install hooks.
- [X] T018 [US1] Add independent operator policy and immutable local binding validation to `src/sheba/presets/store.py` for [`InstancePolicy.host`, `InstancePolicy.instance_id`, `InstancePolicy.root`, `InstancePolicy.decision_id`, `InstancePolicy.requirement`](data-model.md#local-policy-and-binding) and [`LocalBinding.revision`, `LocalBinding.host`, `LocalBinding.binary`, `LocalBinding.instance_id`, `LocalBinding.root`, `LocalBinding.model`, `LocalBinding.provenance`, `LocalBinding.roles`, `LocalBinding.rule_fingerprints`, `LocalBinding.modes`](data-model.md#local-policy-and-binding). Accept a missing assistance choice provisionally only after the separate interactive warning. Preserve existing policy.
- [X] T019 [US1] Resolve a sole eligible instance or explicit selector in `src/sheba/config.py` and `src/sheba/types.py`. Validate all original references first, then materialize one flat Machine profile only for that explicit entry. Keep normal configuration and grant editing independent of it.
- [X] T020 [US1] Model installation snapshots and durable intent in `src/sheba/presets/store.py` using [`EntryRecord.name`, `EntryRecord.change_id`, `EntryRecord.installation_id`, `EntryRecord.activation`, `EntryRecord.launcher`, `EntryRecord.binding`, `EntryRecord.selections`, `EntryRecord.pending`](data-model.md#entry-and-plan) and [`PendingOperation.id`, `PendingOperation.kind`, `PendingOperation.installation_id`, `PendingOperation.accepted_digest`, `PendingOperation.precondition`, `PendingOperation.current_binding`, `PendingOperation.proposed_binding`, `PendingOperation.before_row`, `PendingOperation.after_row`, `PendingOperation.before_file`, `PendingOperation.after_file`, `PendingOperation.phase`, `PendingOperation.withdrawals`](data-model.md#entry-and-plan). Preserve the distinction between never installed and retired.
- [X] T021 [US1] Implement launcher staging and target-row verification in `src/sheba/shim_state.py` and `src/sheba/shims.py` for [`Launcher.path`, `Launcher.identity`, `Launcher.digest`, `Launcher.sheba_bin`](data-model.md#entry-and-plan) and [`ShimRecord.name`, `ShimRecord.host`, `ShimRecord.profile`, `ShimRecord.sha256`, `ShimRecord.sheba_bin`](data-model.md#entry-and-plan). Check all reserved names, hand-written choices and registered directories. Protect the reserved directory, aliases and installed names against ordinary export, prune and force.
- [X] T022 [US1] Compute independent preparation, default interactive launch and observed readiness results in `src/sheba/presets/planning.py` for [`ChangePlan.operation`, `ChangePlan.selectors`, `ChangePlan.cwd`, `ChangePlan.policy`, `ChangePlan.host`, `ChangePlan.bindings`, `ChangePlan.components`, `ChangePlan.verification`, `ChangePlan.availability`, `ChangePlan.affected_selections`](data-model.md#entry-and-plan). Preserve valid omitted choices and give one safe next action for a missing or conflicting input.
- [X] T023 [US1] Derive the ordered diff and deterministic acceptance digest in `src/sheba/presets/planning.py` for [`ChangePlan.installed_state`, `ChangePlan.installation_id`, `ChangePlan.change_id`, `ChangePlan.script`, `ChangePlan.row`, `ChangePlan.grants`, `ChangePlan.action`, `ChangePlan.result`, `ChangePlan.evidence_ids`, `ChangePlan.changes`, `ChangePlan.digest`](data-model.md#entry-and-plan). Recompute from fresh inputs under lock, reject changed plans with exit 4 and preserve timestamps on a true no-op.
- [X] T024 [US1] Implement confirmation and initial publication in `src/sheba/presets/service.py` and `src/sheba/presets/store.py`. Coordinate grant-dependent activation and grant writers via `src/sheba/safeio.py` and `src/sheba/policy.py` using the [ordered locks](data-model.md#grant-continuity). Ask outside locks, stage only after acceptance, revalidate, persist intent and any separately confirmed first policy, publish the fixed script without replacement, merge just its v1 row and activate last. Do not create grants or rewrite native or shell settings.
- [X] T025 [US1] Dispatch the strict private `_preset-launch` prefix from `src/sheba/cli.py` into `src/sheba/shims.py`. Verify ownership, active ID, recursion and trusted executable through literal exec under one close-on-exec state lock for all launches. Isolate exact probes before project checks. For all grant-dependent ordinary launches also hold the T024 Machine lock through exec. Recheck final authority and scrub private environment values.
- [X] T026 [US1] Expose apply, dry run, exact plan acceptance, check and doctor in `src/sheba/cli.py` and `src/sheba/presets/service.py`. Render the [structured results](contracts/cli-contract.md#structured-results), login implications, component sizes, discovery changes, absolute path, PATH precedence and remaining blockers. Keep `--entry` a label and preserve non-preset reports.
- [X] T027 [US1] Run the paired offline setup and launch tests in `tests/test_presets.py` and `tests/test_shims.py` with empty caches. Verify independent local models and instructions, no cross-machine transfer, and zero changes on repeat.

**Checkpoint**: A fixture can demonstrate the complete first installation and diagnosis. Use only test-local qualification for fixtures. Real Pi promotion requires the next two P1 stories.

## Phase 4: User Story 2 - Work in Pi with visible manual prompts (Priority: P1)

**Goal**: Show useful status and practical daily guardrails (sensitive-file protection and risky-command confirmation without per-write prompts) in one dedicated terminal. Covers FR-009–FR-014, SC-003, SC-004 and SC-009.

**Independent Test**: Run [P1 B](quickstart.md#b-handoff-display-and-actual-prompts) with a real PTY and a synthetic coding responder. Resize, change branch, refuse, allow once, refuse again and lose the extension during reload. Count effects independently of prompts.

### Tests for User Story 2

- [X] T028 [P] [US2] Cover [Pi terminal acceptance](contracts/launch.md#pi-terminal-acceptance) in `tests/test_shims.py`. Exercise redirected streams, mixed probe arguments, RPC, print, JSON, conflicting profiles, trust or package overrides, copied grants, private environment filtering, endpoint locks and unsupported projections.
- [X] T029 [P] [US2] Add [manual decision](contracts/approval.md#decision-order) tests to `tests/test_preset_approval.py`. Unit-test absent, mandatory and mismatched policies and exercise their refusal at activation and ordinary launch, then cover reads, sensitive targets, writes, edits, commands, unfamiliar tools and stale confirmations.
- [X] T030 [P] [US2] Build opt-in PTY trials in `tests/test_host_evidence.py` for the actual extension order, isolated help and version, instruction marker, width changes, branch and prompt events, reload, rule loss, handler loss and session replacement. Instrument reviewer traffic and effects separately.

### Implementation for User Story 2

- [X] T031 [US2] Separate the terminal candidate from existing Pi resource and write pins in `src/sheba/hosts/pi.py`. Resolve final cwd and dual TTY, enforce [the exact Pi invocation](contracts/launch.md#pi-terminal-acceptance) and refuse mismatched package settings, discovery, trust, session placement and service restrictions.
- [X] T032a [US2] M1. Pin the four-package Guardrails closure, exact ordered entrypoints, provenance notices and Pi 1.10.0 standalone. Publish the unqualified candidate metadata and offline restoration checks.
- [X] T032 [US2] M2. Validate the dedicated Guardrails instance using the pinned defaults in `src/sheba/hosts/pi.py`. Reject missing or changed components, unexpected global or project overrides and unsupported policy. Wire the ordered entries and assistance disclosure through the shared launch flow.
- [X] T033 [US2] Implement the three width layouts in `src/sheba/presets/catalog/pi-footer.ts` with public `setFooter`, cell-aware themed text, model, effort, activity, branch, context and available usage counters per the [layout table](contracts/launch.md#pi-terminal-acceptance). Keep input usable and avoid polling, Git subprocesses and model traffic.
- [X] T034 [US2] M2. Verify public prompt and lifecycle events for Guardrails in `src/sheba/presets/catalog/pi-footer.ts`. Prioritize waiting and uncertainty and clear stale readiness or subscriptions on reload.
- [X] T035 [US2] M3. Freeze the reviewed final manifest and rule digest after L2. Verify the production catalog through the installed wheel and check the wheel contains only portable catalog assets and first-party displays. Keep third-party packages and native state external.
- [X] T036 [US2] M3. In isolated Linux x86_64 homes verify Pi 1.10.0 standalone, both Guardrails 0.24.2 entrypoints and the footer in order. Check model, instructions, exact probes, no added packages and zero reviewer requests. Confirm exit 4 before handoff for saved project and parent trust in the installed-wheel trials. The PTY verifies width-specific markers at 60/69/70/90/119/120/130 columns, CJK, branch changes and waiting state. The dedicated rendering and lifecycle harness in `tests/test_preset_pi.py` verifies row counts `1/1/2/2/2/3/3` at those widths and reload listener disposal.
- [X] T037 [US2] M3. In the Guardrails PTY trial verify ordinary coding, selected existing sensitive files, separate preview reads and independent `0/1/0` starts and effects for refuse, allow once and refuse of an inert gated command. Record session allowances, reload, no UI, helper availability and request counts.
- [X] T038 [US2] M3. Benchmark native Pi, footer only, identical Guardrails entries and footer without Sheba, and managed r1. Report cold preparation separately and at least 12 matched warm repetitions with median and p95 to first input and first result, extra processes and requests.

**Checkpoint**: Evaluate interactive assistance only. Keep the historical continuous-enforcement `FAIL / failed` visible. An unreliable loss warning limits the combination to experiments. Do not promote it through a version constant.

## Phase 5: User Story 3 - Change or retire one entry safely (Priority: P1)

**Goal**: Change, recover or retire a single entry without undoing another change or a withdrawal. Covers FR-015–FR-019, SC-002 and SC-005.

**Independent Test**: Use [P1 C](quickstart.md#c-independent-homes-and-recovery) to terminate each transition on a fixture machine, change a sibling row, revoke permission and retry. Check both native entries and the independent home after removal, then repeat removal and reinstall.

### Tests for User Story 3

- [X] T039 [P] [US3] Test remove and recover [preview, acceptance and exits](contracts/cli-contract.md#preview-and-acceptance) in `tests/test_presets.py`. Kill subprocesses before and after each intent, script, row, activation, withdrawal and recovery commit. Include a stale absent-state preview spanning install and removal. Recover an interrupted `--cwd` apply from a different project with different grants, both before and after replacing the original directory. Interrupt first policy creation and reject activation without that same decision. Confirm automated disablement and recovery of its cleanup without policy, project or grant.
- [X] T040 [P] [US3] Add [ownership and launch races](contracts/launch.md#compatibility) to `tests/test_shims.py` for exact probes, public and private handoffs, disablement, stale IDs, concurrent row updates, edited or vanished files, legacy prune and inaccessible registered directories.
- [X] T041 [P] [US3] Test independence of ledger recovery, grants, sync and preset recovery in `tests/test_sync_recover.py`. Attempt recovery into use with missing, mandatory, invalid or mismatched policy. Require refusal without reconstructing policy. Inject intervening withdrawal and failed cleanup. Preserve unrelated native and projection state.
- [X] T042 [P] [US3] Exercise both independent open controls in `tests/test_secret_boundary.py` for setup, status, recovery, removal, probes and public and private normal launches. Check zero protected reads through exec, zero extra stdout and no sensitive fields in diagnostics, records, scripts or logs.

### Implementation for User Story 3

- [X] T043 [US3] Implement the [entry transitions](data-model.md#entry-lifecycle) in `src/sheba/presets/store.py` for upgrade and explicit revision reversal. Keep the authorized binding active until replacement, reject executable relocation, advance change identity and retain retirement identity even on partial unwind.
- [X] T044 [US3] Implement disable-first removal in `src/sheba/presets/service.py` and `src/sheba/shim_state.py`. Drop selections, unlink only verified output, merge the latest target-row deletion and retire. Handle missing pairs, a lone proven row and foreign contents explicitly. Preserve possibly live objects and report PATH resolution after removal.
- [X] T045 [US3] Implement resumable per-entry recovery in `src/sheba/presets/store.py` and `src/sheba/presets/service.py`. Match before and after identities. Only for activation, reconstruct the original confirmation and recheck authority in the original directory under the applicable T024 locks. Discard uncommitted enrollment. Finish withdrawals forward using only the local state lock and verified ownership. Preserve unrecognized states and offer one reconciliation action.
- [X] T046 [US3] Wire `preset remove` and `preset recover` through `src/sheba/cli.py` and `src/sheba/presets/planning.py`. Reuse inert previews, refusal and no-op handling, locked confirmation checks and redacted results. Keep native `recover` separate and grant withdrawal independent of broken entries.
- [X] T047 [US3] Run the interruption and handoff matrix in `tests/test_presets.py`, `tests/test_shims.py`, `tests/test_sync_recover.py` and `tests/test_secret_boundary.py`. Require every outcome to be authorized and complete or explicitly unavailable, with no post-disable exec, resurrected consent, lost edits or unrelated writes. Verify stale acceptance exits 4.
- [X] T048 [US3] M3. Complete the pinned Guardrails r1 production-wheel lifecycle in two independent HOME/XDG setups on one physical machine in `tests/test_pi_distribution.py`. Verify old-script rejection, independent reinstall and native Pi in both homes. Record redacted evidence in `docs/daily-presets.md`. A second physical machine is optional.

**Checkpoint**: The smallest releasable increment is US1–US3 plus the applicable final checks. A missing tracer, missing native proof or failed acceptance condition keeps the affected claim unavailable.

## Phase 6: User Story 4 - Choose who may review actions in one worktree (Priority: P2)

**Goal**: Establish, check and retire worktree consent independently of installation and ordinary clone grants. Covers FR-020–FR-024, shared reporting for FR-029 and SC-006.

**Independent Test**: Use a synthetic qualified tuple, two linked worktrees, a copied clone, two state roots and one Machine file. Compare concurrent manual and smart launches, then interrupt revocation and recreate identical grant fields. Observe actual destinations and the next launch after manual withdrawal.

### Tests for User Story 4

- [X] T049 [P] [US4] Add [enrollment and withdrawal](contracts/approval.md#admission-and-consent) cases to `tests/test_preset_approval.py`. Test explicit selectors, separate disclosure, automation refusal, wildcard grants, copied and changed identities, sibling isolation, stale routes, uncommitted consent and a missing reviewer on return to manual.
- [X] T050 [P] [US4] Add the [two-state-root interruption trials](quickstart.md#smart-approval-trials) to `tests/test_resources.py`. Pause before exec, reverse the race, check lock release, inject independent and combined retirement failures, interrupt each mutation, reuse file metadata and restore identical grant fields after restart. Interrupt alternate-root sync of a changed grant on both sides of the first durable invalidation. Test refusal while mismatched, retry and restoration of the old value.
- [X] T051 [P] [US4] Test `grant` and projection-free `sync` in `tests/test_sync_recover.py` with dangling or unsafe witnesses, foreign markers, an unavailable owner root, failed projection cleanup, broken entry data, unchanged grants, unrelated clones and unavailable directory locking.
- [X] T052 [P] [US4] Check smart preview, change scope, machine-readable diagnostics and manual withdrawal in `tests/test_presets.py` against the [CLI contract](contracts/cli-contract.md). Verify withdrawal without policy, grant, reviewer or shared locking, affected worktrees, redacted scope and continuity changes, timing of consent and zero requests through startup. Check both hosts against the same [observable outcomes](contracts/approval.md#observable-outcomes), including an absent observation and a coding-only report.

### Implementation for User Story 4

- [X] T053 [US4] Derive [`WorktreeKey.clone_id`, `WorktreeKey.common_dir`, `WorktreeKey.root`, `WorktreeKey.git_dir`, `WorktreeKey.reverse_registration`, `WorktreeKey.identity_hint`](data-model.md#local-policy-and-binding) in `src/sheba/git_identity.py` using the existing verified Git checks. Resolve [`Selection.worktree`, `Selection.consent`](data-model.md#local-policy-and-binding) in `src/sheba/presets/consent.py`. Distinguish a new manual worktree from a stale enrollment at the same path.
- [X] T054 [US4] Model [`GrantGeneration.id`, `GrantGeneration.clone`, `GrantGeneration.grant_fingerprint`, `GrantGeneration.state_root`, `GrantGeneration.witness`](data-model.md#grant-continuity), [`GrantFingerprint.scopes`, `GrantFingerprint.identity`, `GrantFingerprint.timestamp`](data-model.md#grant-continuity) and [`MachineWitness.clone`, `MachineWitness.machine`, `MachineWitness.state_root`, `MachineWitness.generation`, `MachineWitness.grant_fingerprint`](data-model.md#grant-continuity) in `src/sheba/presets/consent.py`. Create proof exclusively on confirmed first enrollment and verify continuity without following foreign state paths.
- [X] T055 [US4] Implement [`RetirementFence.schema_version`, `RetirementFence.kind`, `RetirementFence.clone_id`, `RetirementFence.operation_id`](data-model.md#grant-continuity) in `src/sheba/presets/consent.py` with the [two independent invalidation paths](data-model.md#grant-continuity). Retain uncertain markers, handle orphan witnesses and clear only proven completed retirements.
- [X] T056 [US4] Extend T024 coordination to consent and retirement in `src/sheba/safeio.py` and `src/sheba/presets/consent.py`. Acquire local `state.lock` then the verified Machine parent descriptor lock nonblockingly, re-read live inputs and hold through final mutation or exec. Refuse contention before mutation. Preserve ordinary grants where smart coordination is unsupported.
- [X] T057 [US4] Integrate retirement with the grant writer in `src/sheba/policy.py` and `src/sheba/tomledit.py` before authority changes. Preserve unchanged grants. Permit revocation even when retirement fails, report each committed outcome separately and prevent regrant or replacement until reconciliation proves retirement.
- [X] T058 [US4] Compare the shared witness fingerprint and reconcile grant removal or replacement across state roots in `src/sheba/state.py` and `src/sheba/resources/projections.py` even without projections. Reuse the held lock, preserve the no-state fast path and report private cleanup failures without silently restoring authorization.
- [X] T059 [US4] Implement consent matching in `src/sheba/presets/consent.py` for [`ReviewConsent.id`, `ReviewConsent.installation_id`, `ReviewConsent.binding`, `ReviewConsent.worktree`, `ReviewConsent.clone`, `ReviewConsent.generation`, `ReviewConsent.instance`, `ReviewConsent.policy`, `ReviewConsent.components`, `ReviewConsent.rules`, `ReviewConsent.provider`, `ReviewConsent.model`, `ReviewConsent.destination`, `ReviewConsent.actions`, `ReviewConsent.categories`, `ReviewConsent.timeout`, `ReviewConsent.per_turn_limit`, `ReviewConsent.fallback`, `ReviewConsent.confirmed_at`](data-model.md#consent-decisions-and-evidence). Require the exact manual baseline, live grant, operator policy and verified reviewer. Separate reviewer and coding routes and prevent project selection, implicit substitution or scope widening.
- [X] T060 [US4] Extend preview and interactive apply in `src/sheba/presets/planning.py`, `src/sheba/presets/service.py` and `src/sheba/cli.py`. Show all [disclosure terms](contracts/approval.md#admission-and-consent), require a separate human decision and activate consent only through the committed reference. Invalidate affected worktrees on installation-wide changes, including reversal. Implement shared reporting for Pi and DSH in `src/sheba/hosts/base.py` and `src/sheba/cli.py`. Separate configured, registered, consulted, waiting, fallback, refused, stale and unknown states. Keep coding and review counts, identities and costs separate. Leave unobserved values unknown.
- [X] T061 [US4] Apply both locks to enrollment, consent replacement, grant-dependent activating recovery and smart handoff in `src/sheba/presets/service.py` and `src/sheba/shims.py`. Recheck proof just before exec. Refuse stale selections and distinguish the launch snapshot from later live host decisions.
- [X] T062 [US4] Implement unconditional worktree withdrawal in `src/sheba/presets/service.py`. Remove just the local reference first under the state lock even without Machine coordination, a grant, reviewer or usable manual setup. Preserve siblings and coding choices, warn about older processes and require cancellation, exit and restart for live changes.
- [X] T063 [US4] Implement the shared matched-trial runner in `tests/conftest.py` for the [four groups of 25](quickstart.md#smart-approval-trials). Start each pair identically, count actual effects, completed work, interruptions, wrong approvals, unnecessary refusals, requests, median and p95 wait and per-destination cost. Apply the SC-008 workload comparison to all attempted pairs and reject any SC-007 violation.
- [X] T064 [US4] Run the interleavings in `tests/test_resources.py` and concurrent fixture launches in `tests/test_preset_approval.py`. Verify zero reviewer traffic on fresh manual launches and no old authority after restart or regrant. Document the dual-storage-failure plus external rollback limitation in `docs/daily-presets.md`.

**Checkpoint**: A synthetic reviewer can prove routing and withdrawal. Repeat concurrent worktree tests with each real candidate before promotion. Withhold smart use where durable invalidation or cooperating filesystem locks cannot be demonstrated.

## Phase 7: User Story 5 - Reduce interruptions in Pi without widening authority (Priority: P2)

**Goal**: Evaluate a single Pi reviewer on eligible requests while keeping manual-only actions private. Covers FR-025–FR-030, SC-004 and SC-006–SC-008.

**Independent Test**: With the same proposed edit compare “explain only” with “fix and test”. Repeat with missing or queued instructions, changed input and a late answer. Observe what reached the synthetic reviewer and what actually changed.

### Tests for User Story 5

- [X] T065 [P] [US5] Encode the [decision table](contracts/approval.md#decision-order) in `tests/test_preset_approval.py`, including denial, human-only publication, destructive changes and privilege changes, ordinary actions, missing or ambiguous risk, depleted budgets, malformed replies, cancellations and a missing human channel.
- [ ] T066 [P] [US5] Add native Pi trials to `tests/test_host_evidence.py` for sole classifier registration, revoked, clipped or queued intent, project and in-session overrides, duplicate handlers, later argument changes, parallel requests, reload and fallback after handler loss.
- [X] T067 [P] [US5] Add synthetic recipient and payload assertions in `tests/test_secret_boundary.py`. Verify no reviewer traffic on setup, discovery, startup, exact probes, human-only actions, prohibitions or changed routes. Exclude private addresses, credentials, comments, raw history, unrelated output and unbounded reads from every permitted send.

### Implementation for User Story 5

- [ ] T068 [US5] Prepare a separately versioned candidate display in `src/sheba/presets/catalog/pi-footer-v2.ts` using the T060 states and public Pi events. Keep revision 1 assets byte-identical. Freeze the new revision’s component digests in `src/sheba/presets/catalog/pi-lite.json` before manual trials.
- [ ] T069 [US5] Run an independent strict manual baseline on the revision 2 candidate’s final manual components in `src/sheba/hosts/pi.py` and `tests/test_host_evidence.py` (do not inherit revision 1’s Guardrails session-allowance semantics). Require this evidence before smart trials. Repeat it if a shared component changes and keep the original entry usable.
- [ ] T070 [US5] Configure the candidate through the public Pi surfaces in `src/sheba/hosts/pi.py`. Evaluate `pi-permission-classifier` 0.7.2 in explicit `llm` mode before gotgenes and the display. Verify one registration, no automatic grant and neither classifier name after returning to manual.
- [ ] T071 [US5] Restrict Pi eligibility in `src/sheba/hosts/pi.py` to actions whose running provider can verify scope before sending and bind a single verdict through execution. Require current instructions, verified recipient and fields, at most one bounded attempt per action and at most one permitted human fallback on indeterminate outcomes. Exclude unprovable actions and reject an empty allowance.
- [ ] T072 [US5] Run the [smart trials](quickstart.md#smart-approval-trials) for Pi in `tests/test_host_evidence.py` including concurrent worktrees, approval changes and fresh manual restarts. Compare public status to observed requests and effects. Compare 100 matched cases per tuple across the four equal groups with real host and simulated reviewer, then repeat separately with a consented real reviewer.
- [X] T073 [US5] Record Pi outcomes and SC-008 metrics in `docs/daily-presets.md`. Add a separately selected smart revision to `src/sheba/presets/catalog/pi-lite.json` only for tuples passing every manual, disclosure, effect and benefit check. Otherwise keep the observed blocker.

**Checkpoint**: A denial or cancellation ends the request. Only a current, explicit low-risk decision may yield one automatic effect. Any unauthorized send, incorrect assurance or broader permission prevents promotion. Keep qualified manual entries usable.

## Phase 8: User Story 6 - Keep DSH workspace limits during review (Priority: P2)

**Goal**: Preserve native workspace limits and admit only verified DSH exceptions. Covers FR-009, FR-020–FR-029, FR-031, SC-004 and SC-006–SC-008.

**Independent Test**: Prove a wrapper or prerelease cannot create an entry. On a verified stable terminal run an ordinary workspace action and a genuinely pending harmless exception, then disable review in flight and resume.

### Tests for User Story 6

- [X] T074 [P] [US6] Check unavailable `dsh-lite` preview, diagnostic blockers, refusal exits, no launcher and no substitute host in `tests/test_presets.py` against the [public commands](contracts/cli-contract.md#public-commands). Include unstable, wrapped, unsupported and unverifiable targets.
- [X] T075 [P] [US6] Add [DSH manual and smart contract](contracts/approval.md#host-constraints) cases to `tests/test_preset_approval.py`. Verify refusal or human confirmation and zero review sends for publication, destructive changes and privilege changes in both modes, including within the workspace. Cover routine operations, manual exceptions, missing risk, inherited reviewer, overlapping providers, unbounded investigation, verdict reuse, unrestricted access and fallback failure.
- [ ] T076 [P] [US6] Build isolated DSH terminal trials in `tests/test_host_evidence.py` for actual workspace limits, exact probes, public review events versus recipients and effects, cancellation, timeout, in-session OFF, unload, next turn, cold restart and session resume.

### Implementation for User Story 6

- [X] T077 [US6] Resolve DSH availability via `src/sheba/hosts/dsh.py` and `src/sheba/presets/inventory.py`. Return a precise blocker until an official stable executable, compatible Core and TUI, version and digest, isolated root and native argument contract can be verified. Keep Web, headless, ACP and T3 outside this decision.
- [ ] T078 [US6] For a verifiable stable candidate, bind a dedicated native `workspace-write + ask` terminal in `src/sheba/hosts/dsh.py`. In `tests/test_host_evidence.py` verify resume, byte-identical isolated metadata probes and zero reviewer requests. Independently count one ordinary workspace effect, `0/1/0` for refuse, allow once and refuse on a pending exception, and zero effects from cancelled, late or changed decisions. Verify all T075 human-only cases inside the workspace require a real confirmation or refusal. Block both modes if any pass silently or lack evidence.
- [ ] T079 [US6] Evaluate Perry 0.16.3 in `src/sheba/hosts/dsh.py` solely for eligible pending requests. Confine reads and the explicit route, disable `guardAutoAllowed`, implicit fallback, reuse and fail-open behavior. Exclude unrestricted Auto. Map public DSH events to the T060 states. Withhold any action lacking provable low risk, final binding or recipient limits.
- [ ] T080 [US6] Verify cancellation at the native boundary in `tests/test_host_evidence.py`. Require outstanding work to stop on OFF, unload, cancellation or timeout, zero effects from stale replies and unchanged workspace limits across turns and resume. Compare DSH status, fallback, actual route and costs with the independent observations, including unknown values. Verify OFF prevents sends on the next turn, cold restart and resume of the same session until explicit re-enablement within valid consent. Test request-only cancellation separately. Verify manual and smart siblings concurrently and revoke independently.
- [ ] T081 [US6] Run the full [four groups](quickstart.md#smart-approval-trials) in `tests/test_host_evidence.py` for each eligible DSH tuple using 100 independent manual/smart pairs and a separately consented real-reviewer repeat. Report SC-008 outcomes separately from Pi in `docs/daily-presets.md`.
- [X] T082 [US6] Gate `src/sheba/presets/catalog/dsh-lite.json` through `src/sheba/presets/inventory.py`. Publish manual independently after T078 passes. Require US4 and T079–T081 for smart. With no stable manual evidence retain only the T077 diagnostic and no catalog entry.

**Checkpoint**: DSH has an independently testable refusal path even when native trials are blocked. No Pi result admits DSH. No failed smart trial withdraws a qualified manual mode.

## Phase 9: User Story 7 - Know which additional experiences are ready (Priority: P3)

**Goal**: Show the benefit, remaining resources and evidence of each optional choice without expanding access. Covers FR-033–FR-036, SC-010 and SC-011.

**Independent Test**: Run each [P3 scenario](quickstart.md#p3-independent-acceptance) in its actual entry. Compare fresh and resumed work after withdrawal and submit feedback against an unchanged and a moved diff. A missing integration must leave other results visible.

### Tests for User Story 7

- [X] T083 [P] [US7] Test clean comparisons, remaining resource origins, unavailable tiers, independent permissions, unknowns and cross-entry evidence rejection in `tests/test_presets.py` against [structured diagnostics](contracts/cli-contract.md#structured-results).
- [ ] T084 [P] [US7] Add separate Codex, AGY terminal, ACP and actual T3 scenarios to `tests/test_host_evidence.py`. Capture exact selected sources and effective human decisions. Reject evidence borrowed from a different version, entry, project or process.
- [X] T085 [P] [US7] Add optional skill source, notice, duplicate, discovery, explicit invocation, withdrawal and actual-use tests in `tests/test_resources.py`. Include a workflow description with no independent execution.
- [X] T086 [P] [US7] Exercise [ReviewBridge v1](../../docs/DESIGN.md#52-neovim-ai-diff-review-plugin-interface-reviewbridge-v1) in `tests/test_mux_review.py` with exact file, change, side and line, moved targets, invalid results, cancellation, clean close and missing editor. Check comment confidentiality and zero tool authorization.

### Implementation for User Story 7

- [X] T087 [US7] Expose per-entry qualification and clean comparison in `src/sheba/presets/planning.py` and `src/sheba/cli.py`. Distinguish zero additional resources from host, project and orchestrator sources. Preserve grants and approval limits across tiers and avoid aliases without demonstrated value.
- [X] T088 [US7] Evaluate public skill roots with a cooperating Codex client in `tests/test_host_evidence.py`. Require exclusive client control of the public root list and preserve unrelated roots. Use two projects, two concurrent processes sharing one home and two restarts. Withdraw from one process, start fresh work before listing or refreshing and verify the other process, preferences, exact sources and resumed history separately. Keep private material out of shared processes.
- [ ] T089 [US7] Verify AGY terminal and ACP independently in `tests/test_host_evidence.py` for working directory, authentication readiness, duplicate resources, selected copy and approval effects. Preserve entry-specific blockers and native guidance when evidence is incomplete.
- [ ] T090 [US7] Exercise discovery, first work, replacement, cancellation and resume through an actual T3 entry using `tests/test_host_evidence.py` and `specs/004-v03-daily-presets/quickstart.md`. Pair with a real terminal control for L3. Use only the orchestrator approval path inside T3. Count visible prompts, effective confirmations and effects by request. Require `1/1/1` on successful human-only actions, no duplicate prompts on any path and zero cancelled effects.
- [ ] T091 [US7] Gate optional skills in `src/sheba/presets/inventory.py` and `tests/test_resources.py` on explicit opt-in, verified source and invocation behavior. Keep third-party material local pending valid notices. Compare correctness and unrelated edits for at least 12 tasks, three repetitions each with the skill absent, visible and explicitly invoked. Require direct evidence for collaboration claims.
- [X] T092 [US7] Validate full feedback through `src/sheba/review/bridge.py` and `src/sheba/review/protocol.py` using the protected v1 channel. Reject stale targets, preserve cancellation and clean close, and provide an ordinary report without an editor. Keep comments out of approval and diagnostics.
- [X] T093 [US7] Update `docs/daily-presets.md` and the readiness guidance in `src/sheba/cli.py` per verified combination. Retain native Codex guidance until benefit and continuity pass. Explain that resumed work may resend old skill content and how to begin fresh work. Withhold unverified full and orchestrated experiences.

**Checkpoint**: Publish only demonstrated differences. The optional tracks share no qualification result and do not gate P1 or P2.

## Phase 10: Polish & Cross-Cutting Concerns

**Purpose**: Run these checks for each proposed delivery increment. Later experiments do not hold up an otherwise complete release.

- [X] T094 [P] Update public help and static command definitions in `src/sheba/cli.py` and `scripts/render-completion.py`. Regenerate `src/sheba/completion.py` and `scripts/sheba`, then run the renderer with `--check` and the completion cases in `tests/test_mux_review.py`. Exclude private verbs and live discovery.
- [X] T095 [P] Align `README.md` and `README.zh-CN.md` with the qualified commands and examples. Explain separate login, offline setup, approval limits, stale consent, older processes and recovery. Label planned, experimental and unavailable combinations accurately.
- [X] T096 [P] Reconcile the evidence matrix in `docs/daily-presets.md` against `docs/DESIGN.md` and `ROADMAP.md`. Record dated, redacted results by stable artifact and tier, including blockers, historical failures and distinct native write status. Check all six constitutional principles without changing milestone commitments.
- [X] T097 Run the applicable scenarios in `specs/004-v03-daily-presets/quickstart.md` from a clean installed wheel and rerun `tests/test_secret_boundary.py` with both positive controls for each new path. Inspect wheel contents, CLI exits, zero side effects, redaction, missing prerequisites and any new disclosures separately.
- [X] T098 Run the frozen offline Ruff format, lint and pytest commands from `specs/004-v03-daily-presets/quickstart.md`. Inspect skips, run `git diff --check` and apply the locked `.github/scripts/verify_repo.py` checks per `.github/workflows/ci.yml`. Record the merge and per-entry release verdicts separately.

## Dependencies & Execution Order

### Phase and user story dependencies

```text
Setup → Foundation → US1 (offline preparation and fixture launch)
                     ├─ US2 (Pi manual trials) ─┐
                     └─ US3 (lifecycle) ────────┴─ P1 release checks
US1 + US3 lifecycle core → US4 (shared consent and withdrawal)
US4 + US2 test infrastructure → US5 (candidate display → manual gate → Pi smart)
US1 + US3 lifecycle core → US6 (DSH diagnosis and native manual baseline)
US4 + DSH manual baseline → US6 (DSH smart)
Foundation + US1 diagnostics → US7 (independent P3 evaluations)
Each proposed increment → applicable Phase 10 checks
```

- **Phase 1 → Phase 2**. Finish the shared setup and foundation before story work. Within each story, write and exercise the tests first, then implement the models, services, interfaces and integration checks in order.
- **P1**. Validate US1 with fixtures. US2 and US3 can proceed independently after US1. The US3 lifecycle core ends at T047. The joint production-wheel trial T048 depends on both, including the installed footer. Keep interrupted activation and recovery in the separate disposable-catalog fault-injection trial. Test candidates in disposable builds before publishing catalog eligibility. Never add a production switch to bypass admission.
- **P2**. Build the consent path once. In US5 freeze T068 before T069, then start T070–T072 only after the new manual baseline passes. Both smart paths need US4, cooperating writers and their own same-revision manual evidence. The DSH negative path can finish without any native release. After T078 the manual part of T082 can ship independently of T079–T081. A blocked host leaves other paths independent.
- **P3**. Start individual research trials after the shared test foundation. Integrate comparison output after US1. Apply individual gates for Codex, AGY, actual T3, opt-in skills and full feedback. No P2 implementation is needed to assess P3.
- **Delivery**. Follow priority order for releases. Reuse Phase 10 for each qualified subset. Record incomplete tasks by ID with the observed blocker and next action. Keep a gated task open until its required evidence exists.

### Parallel examples by story

Each row gives two independent assignments after the indicated prerequisites. Serialize edits when later rows reuse a file.

| Story | Start after | First assignment | Second assignment |
| --- | --- | --- | --- |
| US1 | Foundation | T013 CLI contract | T014 launcher contract |
| US2 | US1 | T028 argument checks | T030 PTY trials |
| US3 | US1 | T039 interruption cases | T040 launch races |
| US4 | US1 and US3 through T047 | T049 consent cases | T050 cross-root races |
| US5 | US4 and US2 test infrastructure | T065 decision table | T067 payload checks |
| US6 | US1 and US3 through T047 | T074 blocked preview | T076 native trial harness |
| US7 | US1 | T085 skill selection | T086 review feedback |

## Implementation Strategy

1. **First demonstration**. Complete setup, foundation and US1. Show inert preview, refusal, offline preparation, repeat and launch on both fixtures.
2. **Release MVP**. Finish US2 and US3. Run Phase 10 on P1. Offer `pi-lite` revision 1 only where the manual terminal, truthful readiness, lifecycle and confidentiality checks pass.
3. **Incremental delivery**. Complete US4 before enabling any smart candidate. Require fewer interruptions on equivalent completed work and zero unapproved effects, disclosures, recipients, broader permissions or false assurances. Simulated routing and consented real judgments need separate results for each host.
4. **Parallel teams**. Assign disjoint test files first. Integrate shared planner, state, CLI and evidence changes with one writer per file. Validate and commit each coherent change before dependent work. Publish optional experiences only when their own user benefit is demonstrated.

## Evidence notes

Use `PASS`, `FAIL`, `BLOCKED` or `NOT RUN` for test execution and `passed`, `failed`, `unmet` or `unverified` for capability. L0/L1 cannot promote native support. L2 terminal results cannot promote an orchestrated entry. Use actual L3 evidence for those claims. Keep real-reviewer trials separate from offline runs and require specific consent. No task is completed by generating this list.

### Implementation evidence

- T001 · `843641a`, Python 3.12.14, focused [baseline selection](quickstart.md#baseline-on-the-current-checkout) across configuration, resources and shims. 18 passed, no observed pre-existing failures. This is regression evidence only.

- T002–T012 · L0/L1. Focused baseline repeated, 18 passed. Checked private records, release catalog, same-revision qualification, decision identity and independent loopback and open controls. The default sandbox denied sockets. Both sinks, Python audit and OS trace ran in the isolated test layouts with local tracing and loopback available. No L2 admission.

- T017, T019, T031–T034 · L0/L1. Inventory checks passed for a disposable offline source including tamper, notice and peer cases. The terminal candidate uses a separately verified instance, public Pi footer API and no classifier. Synthetic cell widths and prompt resets are covered separately from native PTY qualification. The release catalog intentionally has no admissible tuples.

- T013–T028, T039–T040, T042–T046, T074, T094 · L0/L1. Two independent fake hosts passed prepare, refuse, repeat and literal exec. Checked the Machine lock from alternate state roots and public preparation with denied private coding selection. Added fault exits at seven transition boundaries, stale installation IDs, missing policy, changed authority, sibling rows and foreign files. Both positive controls and the public/private synthetic lifecycle passed Python audit plus OS tracing with a synthetic catalog installed only inside the tests. Default dry runs return structured blockers. Production Pi and DSH handoffs remain unqualified. Completion generator check passed. Fish execution unavailable on this workstation.

- T029, T041, T047, T063 · Focused matrix passed after the final footer digest update. Exercised inactive probes, cross-root revocation in both orders, lost inputs during recovery, unrelated ledger and projection state, native sync and fixture-specific dual tracing. The decision oracle and four matched groups of 25 validate the test harness. No actual reviewer traffic was generated and no approval performance claim follows.

- T030, T036–T037 partial · Linux x86_64 Pi 1.10.0 and gotgenes 53.0.0. Two opt-in native PTY tests passed their observation assertions. A traced writer produced 0/1/0/0 effects for refusal, one approval, refusal and timeout, with 14 coding requests and zero reviewer requests. Removing the extension wrapper and reloading produced a warning and one unprompted write. Continuous enforcement FAIL / `failed`. No managed release, two-machine parity or benchmark claim. T065 and T075 passed the portable decision and refusal matrix only, including human-only actions within the workspace. No native DSH evidence.

- T050–T058 · 32 targeted continuity, sync, legacy grant and projection tests passed. The CLI discloses the grant decision, continuity retirement and projection cleanup separately. The state and Machine locks coordinate participating writers. An external change reversed before the first durable invalidation, or a complete external rollback after both independent retirement paths fail, cannot be detected from the restored bytes.

- T049, T052, T059–T062, T077, T082–T083, T087 · The focused lifecycle, diagnostics and tracing selection passed 111 tests. The 100 approval tests include synthetic observations, coding/review separation and invalidations. Enrollment uses a synthetic qualified adapter only. Live approval signals and reviewer service support are unverified. Pi and DSH diagnostic paths ship without an admitted native tuple. Full and orchestrated aliases are unavailable.

- T088 · Native Linux x86_64 Codex app-server 0.179.0, isolated stdio and mock loopback. Tested two projects, two processes and two restarts in one disposable home. 11 requests. With an exclusive cooperating client, new work dropped the withdrawn skill before listing, the peer and unrelated roots survived, exact paths distinguished duplicates, and resumed work retained earlier explicit content. Unverified for Sheba launch, human approval or T3. The 0.178.0 controls remained historical only.

- Independent review · Reproduced five regressions and verified all five fixes. Bulk pruning cannot retire a managed row after DATA relocation. A nested repository cannot withdraw its parent’s consent. Broken ownership still permits a durable withdrawal or disablement, with cleanup deferred. Diagnostics compare runtime evidence to the remote coding ID, and recovery retains the original directory’s launch blocker.

- T086, T092 · 157 focused v1 and exact-target checks passed, including 13 strict cases on the final test file. Initial run overlapped fixture source edits and was repeated after stabilizing them. 33 native Neovim 0.11.2 headless cases passed. The internal full-review path requires an authorized observer and rejects changes to the diff, worktree and line anchors. No production rendering or end-to-end full preset is qualified.

- T030, T035–T038, T068–T069 · First-party display digests are frozen separately. Both revisions passed simulated width, privacy and disposal checks and installed wheel checks. Four isolated native Linux PTY cases reproduced the observed manual results and the provider-loss failure on both revisions. Full package locks, two-machine authorization, exact handoff parity and throughput evidence remain outstanding. No complete manual baseline means no smart admission. A permission service registering or returning a decision does not identify a reviewer.

- T064, T067, T097 · 153 focused checks passed, including concurrent handoff and withdrawal, the synthetic recipient and disclosure limits, and the installed-wheel checks on isolated homes with tracing controls. A synthetic recipient proves the fixture contract only. No live reviewer was contacted. Qualified-host wheel scenarios remain blocked separately.

- T084, T089 · Isolated Linux x86_64 AGY 1.6.1, one test passed and two blocked after recording the login selector in a real terminal and an ACP 1 handshake followed by authentication required. Synthetic MCP inventory appeared only with the declared source. No authenticated selection, approval or actual T3 results.

- T085, T091 · Opt-in inventory checks bind the collected tree, reviewed attribution hashes for redistribution, explicit source and fresh-task withdrawal. The synthetic controls reject duplicate names, stale evidence and workflow text without independent work. No third-party content shipped. The real 12-task comparison is NOT RUN.

- Consent recheck · Four new cases failed on the prior implementation and passed after correction. A foreign local generation is preserved without stopping retirement of a matching shared witness. Import-only repair cannot renew consent. Removal lists all affected worktrees. Revoked and regranted selections are stale until addressed. The follow-up with the loopback fixture required network namespace support outside the default test sandbox.

- T035–T037, T068–T069 · Follow-up native test with the six native prebuilds and oversized generated parser.c omitted from tree-sitter-bash. The WASM parser handled the synthetic command in a separate Pi process without executing the command. Both displays rendered the expected markers at all seven widths, including the CJK project on wide screens. Four native cases passed. Provider loss still caused one unconfirmed write per revision. The external loader and session-wide permission option remain unresolved.

- T094 follow-up · The full suite exposed two stale Bash and Zsh test assumptions about a single `recover` command. Scoped the assertions by top-level and nested verbs and verified the distinct flag sets. Three shell text controls and the new optional skill test passed.

- T073, T093, T095, T096 · Published the bounded host evidence in [daily presets](../../docs/daily-presets.md#observations-on-2026-12-20). The three README commands plus a smart preview and recovery preview exited 0 in a clean synthetic home with zero new files. Readiness stayed blocked. Codex human-readable output now distinguishes native terminal guidance and resumed history from the next action. The JSON contract is unchanged.

- T035–T037, T048 · [Standalone rehearsal](../../docs/daily-presets.md#pi-standalone-follow-up-on-2026-12-20) PASS on Linux x86_64. Verified nine pinned archives, 234 host members including the embedded runtime and loader in the Pi executable, and a reproducible 1,369-file plugin tree. Repeated the four probes and two terminal starts with a test catalog in the checkout and an isolated wheel install. Repeated use after a task required accepting Pi's matching changelog marker. A separate wheel trial confirmed the 0/1/0 write sequence on two PATHs. One machine and a synthetic catalog cannot establish release readiness. The session grant and provider-loss failures stand.

- T038 · Exploratory timing PASS with four groups of 12 matched warm starts and four excluded traced controls. The managed fixture took 7.26 s median to first input and 7.49 s to first read result on a shared machine. No reviewer or MCP traffic. Repeat with the final release inputs.

- T037 · [Lightweight controls](../../docs/daily-presets.md#lightweight-manual-approval-experiment) PASS for two isolated PTY sequences and 16 simulated decision cases. For deny, allow once, cancel and timeout, file write and edit each produced 0/1/0/0 writable opens. The fixed Bash command produced 0/1/0/0 starts. The two sequences used 56 and 64 loopback coding requests, with zero review requests. Both controls ran with only the official host archive and its unpacked distribution. Removing the tool provider stopped mutations. Removing both components still allowed one native preview read. Cancellation during native Bash startup still permitted a process start. Continuous protection and strict cancellation remain **FAIL / failed**. No production entry uses these fixtures.

- T038 · [Startup measurements](../../docs/daily-presets.md#startup-measurements) PASS for exploratory measurements only. Two runs rotated six groups through 12 warm starts each. The lightweight condition reached first input sooner than direct gotgenes in both runs but covered fewer actions. Managed startup moved in opposite directions. In 20 separate pairs changing only the inventory parser, median paired savings to handoff were 184 ms elapsed and 85 ms of process CPU time. Retain full verification at launch. End-to-end improvement remains unverified.

### Outstanding qualification work

| Tasks | Test execution | Capability | Remaining evidence |
| --- | --- | --- | --- |
| T036–T037 (Guardrails r1) | PASS | passed | Traced helper executions on both PATH configurations, PTY footer markers, exact rows and listener disposal in the dedicated harness, saved trust refusals, synthetic sensitive files, separate starts and effects, native reload and no-UI controls. |
| T038 (Guardrails r1) | PASS | passed | Four rotating conditions with 12 measured starts each and process and helper attribution from four excluded traced warm-ups on one physical machine. |
| T035, T048 (Guardrails r1 release) | PASS | passed | Production catalog in an offline-installed wheel and a complete lifecycle in two independent HOME/XDG setups on one physical Linux x86_64 machine. |
| Guardrails r1 optional second physical machine | NOT RUN | unverified | Repeat the installed-wheel lifecycle on separate hardware if needed. |
| T068–T069 (historical gotgenes baseline) | BLOCKED after partial L2 observations | unverified, continuous enforcement failed | Separate revision 2 manual baseline and approval invariants before smart trials. |
| T066, T070–T072 | NOT RUN | unverified | First qualify the same manual revision. Then verify runtime registration, routing and action binding before attempting the paired and separately consented live trials. |
| T076, T078–T081 | BLOCKED | unverified | A verified native stable DSH release and matching terminal are required before exercising workspace policy, pending approvals, OFF, cancellation and resume. |
| T084, T089–T090 | BLOCKED | unverified | AGY authentication and actual T3 entry-specific prompts, approval counts, effects and recovery. Terminal evidence is separate. |
| T091 | NOT RUN for real workload | unverified | Require the same 12 tasks with three runs in each of three conditions, measured with actual invocation and matching sources. No implicit redistribution or activation. |

### Merge checks and release verdicts

- T098 lightweight follow-up · Targeted offline preset, Pi and host-evidence tests recorded 345 passed and 50 skipped. The preset and wheel selection across the secret-boundary, shim and resource suites recorded 46 passed. Seven isolated native observations ran separately, including the two lightweight controls rerun after the preview changes. The 54 passing local inventory and lightweight checks overlap the targeted suite. The two opt-in terminal tests were skipped there. This follow-up did not repeat the full suite.
- T098 standalone follow-up · The final collection contained **7,356 tests**. Frozen offline batches on Linux x86_64 and Python 3.12.14 recorded **7,301 passed, 55 skipped, zero failures**. The additional opt-in launcher rehearsal needs the nine pinned archives and the unpacked host. Its isolated checkout and installed-wheel passes and the four native observations are separate from these totals. The latter still record a provider-loss failure.
- T098 · Linux x86_64, Python 3.12.14. Frozen offline pytest ran in batches with isolated temporary roots. Compared node IDs against the final collection. **7,315 distinct tests, 7,261 passed, 54 skipped.** The original long-running serial invocation overlapped changes to the review fixtures and was interrupted. All 16 tests in the affected review groups passed again on the stable tree. The two static completion failures were corrected and all 193 resource tests passed on rerun. Repeated and opt-in runs are excluded from the totals.
- Skips comprise 47 host cases (missing opt-in pins, unavailable or different host versions, wrapper or authentication), four Darwin-only cases and one each for Fish availability, Linux single-tracer handoff and Rex display attachment. The separate pinned native observations above do not turn skipped checks into passes.
- **Local merge checks PASS with the listed skips.** Frozen offline Ruff format and lint, static completion regeneration check, Git whitespace checks and the locked repository path, secret and Markdown checks passed. No remote CI result is claimed.
- **Historical pre-freeze verdict.** Both Pi revisions, DSH, full feedback and new orchestrated presets were blocked. The verified native Codex and AGY observations have the limited scope described above. No existing native write capability changed.

### Guardrails revision 1 evidence

- **Current release verdict.** Pi Lite r1 manual interactive terminals are qualified for the pinned Linux x86_64 Pi 1.10.0 standalone with Guardrails 0.24.2. Pi r1 smart, r2 manual/smart, DSH, full feedback and orchestrated entries remain blocked. Native writes retain their separate admission.
- T035 and T048 · Production-wheel acceptance PASS on one physical machine with two isolated HOME/XDG setups. The real installed console used the packaged catalog with checkout source masked. Both homes verified unchanged repeat apply, four native probes, project instructions and model, ordered descriptor handoff, saved trust refusal and dual open audits with positive controls. A was removed twice and reinstalled with a new ID. Its old script exited 4 while B remained usable. Both native entries ran after final removal. The optional second physical machine remains NOT RUN / `unverified`.

- T032a · M1 archive and inventory checks PASS. The opt-in verified the 234-member official Pi distribution and restored the four pinned npm packages into a 334-member tree. Repeating restoration preserved timestamps. The schema checks cover the settings-to-UI runtime edge, the two ordered permissions entrypoints, notices and fail-closed restoration. This archive-only run left runtime capability unverified and assigned no qualification.
- T032 and T034 · M2 integration and regression gates passed. The locked apply replan reports exit 6 for injected filesystem I/O errors at ancestor `.pi` and global `extensions/` inspection.
- T036–T038 · Five pre-freeze opt-in cases and the interleaved `execve` regression passed on one Linux x86_64 machine on 2026-12-22. Two disposable-catalog wheel homes passed with the checkout source masked. See the [Guardrails 0.24.2 standalone verification](../../docs/daily-presets.md#guardrails-0242-standalone-verification) for the L2 counts and benchmark. The earlier gotgenes and lightweight observations retain their original PASS, FAIL and BLOCKED outcomes.
- Pre-freeze M3 regression gates · 377 preset and distribution tests passed with seven opt-in skips. Separately, 24 selected secret-boundary, shim and recovery tests passed. The five pinned cases above ran separately from the default regression counts.
- T035 pinned verification · The production-wheel test passed separately. The full pinned Guardrails suite passed all seven selected cases with zero skips.
- T035 regression gates · 384 preset and distribution tests passed with eight opt-in skips. The preset selection across secret-boundary, shim and recovery tests passed all 25 cases. The pinned production wheel was 537,271 bytes and its catalog was 159,604 bytes.
