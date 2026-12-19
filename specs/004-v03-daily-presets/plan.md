# Implementation Plan: Daily presets and smart approval

**Branch**: `docs/v03-daily-presets` | **Date**: 2026-12-19 | **Spec**: [004-v03-daily-presets](spec.md)

**Input**: [Feature specification](spec.md), [daily presets proposal](../../docs/daily-presets.md), [product design](../../docs/DESIGN.md) and [roadmap](../../ROADMAP.md) at `9d2b46c`. Spec Kit identifies this directory as `004-v03-daily-presets`.

## Summary

Prepare one familiar `pi-lite` command on two machines. Each installation keeps its own host, model, policy and worktree permissions. Start with a portable recipe, one machine-local binding, a first-party responsive footer and an explicitly approved manual prompt extension. Provide an inert preview, an offline installation, precise diagnosis and independent removal. Keep ordinary `pi` available.

Then qualify one optional smart reviewer per worktree and entry. Pi and DSH must each demonstrate their own manual baseline. A failing smart candidate leaves qualified manual installations usable. Codex, AGY, T3, optional skills and full review have separate promotion conditions. OMP has no maintenance, migration or cleanup work. The existing v0.3 gate, package version and v0.4 scope remain unchanged.

## Technical Context

**Language/Version**: Python 3.12+ for the CLI. TypeScript for one host-loaded Pi display per revision using public Pi APIs. Keep prior revision assets immutable.

**Primary Dependencies**: Existing Python standard library, Hatchling packaging, frozen development dependencies and Git. No added Python runtime dependencies. The release contains the recipe and footer. A verified external local tree supplies the permission provider and its dependencies. The [candidate matrix](research.md#1-which-versions-can-supply-evidence) records the evidence boundary for each host.

**Storage**: Existing three-tier configuration and Sheba XDG directories. Immutable local components, one reserved launcher directory, v1 ownership rows and atomic entry records. Independent instance policy, grant continuity and per-worktree consent. For smart use, an owner-only Machine witness ties the grant generation to one state root. A separate retirement marker blocks stale consent across roots if cleanup fails. Losing continuity requires fresh consent. The existing `state.lock` controls state changes. Starting in P1, a descriptor lock on the shared Machine directory serializes cooperating grant changes with every grant-dependent preset handoff across state roots. P2 also protects enrollment and reconciles grant fingerprints in the shared witness. A purely local withdrawal or cleanup uses only the local state lock. For external edits, the [durable invalidation boundary](data-model.md#grant-continuity) distinguishes reconciliation from a read interrupted before it can take effect. No native settings or session migration.

**Testing**: pytest with disposable HOME/XDG and synthetic providers, fault injection, independent effect counts, dual secret-open controls, real PTY tests and separate orchestrated observations. Frozen Ruff and repository verification. See the [validation guide](quickstart.md).

**Target Platform**: Linux and macOS local filesystems, separately admitted for each platform and architecture, without sudo. Preserve [existing threat boundaries](../../docs/DESIGN.md#72-threat-model-safe-local-io--secret-boundaries).

**Project Type**: Headless CLI and thin named launchers with host-rendered terminal UI.

**Performance Goals**: Zero extra polling, Git processes or model traffic from the display. No writes or host execution during preview. Track cold preparation separately. Report median and p95 from at least 12 matched warm runs of four configurations. Smart review must lower interruptions for equivalent completed work with zero unauthorized effects or disclosures.

**Constraints**: Existing grant and endpoint policy always wins. No package resolution at launch, shared native writes, implicit smart consent, prompt claims after loss of readiness, permanent execution approval, resident supervisor or transcript inspection. Sheba must open zero credential or session files for reading through handoff. A host integration must prove its runtime behavior before promotion.

**Scale/Scope**: One local operator, two independent machines, linked worktrees, one installation per named entry on each machine. First candidate `pi-lite` revision 1 is manual only. A later Pi revision and `dsh-lite` can qualify independently. Every smart combination needs 100 paired cases plus separately consented real-model evidence.

## Constitution Check

[Constitution 1.1.0](../../.specify/memory/constitution.md) applies to every artifact. The table records design review before research and after Phase 1. PASS here concerns the design alone. Runtime status is recorded separately below.

| Principle | Before research | After design |
| --- | --- | --- |
| I. Native hosts and ownership | PASS · public host interfaces, existing named shims | PASS · [single-entry publication](contracts/launch.md#single-entry-publication) reuses marker, SHA-256 and sole v1 ownership. Activation cannot claim a file. Shared launch core and literal exec. |
| II. Configuration and authorization | PASS · existing layers and final visibility gate | PASS · transient Machine profile, [worktree consent](data-model.md#grant-continuity), rechecked final arguments, directory, grants and scrubbed environment. No private shared-daemon bindings. |
| III. Safe I/O and credentials | PASS · read-only planning and zero secret opens | PASS · [private roots](data-model.md#roots-and-invariants), descriptor checks, redaction, exact minimal probes, no host probes in preview, dual positive controls. |
| IV. Native writes and recovery | PASS · no additional native writes | PASS · [entry recovery](data-model.md#entry-lifecycle) handles only owned artifacts. Existing native ledger, write proofs and recovery remain independent. |
| V. Headless core | PASS · Python controls policy and state | PASS · [CLI](contracts/cli-contract.md), display and [approval](contracts/approval.md) separate launch decisions from host events. No package manager, general runtime guard or new review wire format. |
| VI. Honest evidence | PASS · identify entry and evidence tier | PASS · [validation](quickstart.md) separates observed effects from availability, and test status from capability state. No synthetic result promotes a real host. |

No principle requires an exception. Stop a conflicting implementation at its gate. A failed runtime test cannot be waived by this design review.

## Project Structure

### Documentation (this feature)

```text
specs/004-v03-daily-presets/
├── spec.md
├── checklists/requirements.md
├── plan.md
├── tasks.md
├── research.md
├── data-model.md
├── contracts/
│   ├── cli-contract.md
│   ├── launch.md
│   └── approval.md
└── quickstart.md
```

### Source Code (repository root)

Planned layout. The new package, assets and tests are implementation targets.

```text
src/sheba/
├── presets/
│   ├── __init__.py
│   ├── catalog/                  recipe manifests and revision-specific Pi displays
│   ├── inventory.py              trusted inventory and offline verification
│   ├── planning.py               pure decisions, diff and confirmation digest
│   ├── store.py                  safe records, intent and recovery
│   ├── consent.py                grant continuity and worktree consent
│   └── service.py                orchestration for the public CLI
├── cli.py, completion.py         selectors, reports and private dispatch
├── config.py, types.py           validated local binding and transient profile
├── git_identity.py, policy.py    final authorization and grant transitions
├── tomledit.py                   existing atomic Machine grant edits
├── safeio.py, state.py           shared locking and sync integration
├── shim_state.py, shims.py       selective publication and launch core
├── hosts/                        versioned decisions in pi.py and dsh.py
├── resources/projections.py      preserve independent projection cleanup
└── review/                       existing protected v1 channel
scripts/render-completion.py      update bundled literals in scripts/sheba
pyproject.toml                    package data and wheel checks
tests/
├── test_presets.py               planner, CLI, publication and fault cases
├── test_preset_approval.py       consent, host decisions and failure cases
├── test_host_evidence.py         independently gated native trials
└── test_secret_boundary.py       audit and OS controls for new paths
```

**Structure Decision**: Put new state and selection logic in a small package. Reuse [resolution](../../src/sheba/policy.py), [safe I/O](../../src/sheba/safeio.py), [Git identity](../../src/sheba/git_identity.py) and [manifest validation](../../src/sheba/shim_state.py). Coordinate changes around the existing atomic Machine writer. Leave unchanged grants and unrelated clones alone. Keep the adapters responsible for translating qualified choices into host behavior. Reuse [existing evidence](../../src/sheba/hosts/base.py) and [ReviewBridge](../../src/sheba/review/) contracts. Package assets must work outside a checkout, with no new published npm tree. Update CLI help, both user READMEs and static completion when the corresponding feature ships.

## Phase 0 findings

[Research decisions](research.md) settle the state owner, activation boundary, inert preview, grant continuity, package selection and independent host gates. Two details shape sequencing.

- The old CLI can run probes and some public launches before checking a grant-related lock. Give generated presets a distinct private entry into the existing launch core. Verify activation through exec for every invocation. Keep a retired change ID to invalidate earlier previews.
- Runtime consent enforcement belongs to the host. An upstream combination that cannot separate mandatory human questions, bound requests or actual targets is withheld. Do not extend Sheba into a new execution platform to make it pass.

## Phase 1 design and delivery dependencies

1. **Establish an inert decision path.** Read safe inputs and validate the original user configuration first. Resolve a single named profile in memory for the final directory. Factor pure resolution from observation and side effects. Compare the preview, locked commit and actual invocation using the same checks, with freshness checks at each boundary.
2. **Publish a reversible entry.** Verify prepared bytes against platform-specific release material. Bind each change to its accepted preview. Use the [entry state machine](data-model.md#entry-lifecycle) for the launcher, current row and active record. Refuse unsupported projections. Confirm interrupted work never grants authority.
3. **Qualify manual Pi.** Gate the current stable candidate separately from the old version constant. Exercise an unchanged host, two prepared instances and the [footer and prompt contract](contracts/launch.md#pi-terminal-acceptance). Prove metadata behavior as well as ordinary launch. Keep mandatory enforcement blocked. Missing dependable failure guidance restricts use to experiments.
4. **Add consent and qualify individual smart combinations.** Require the same revision's manual baseline. Verify [grant continuity](data-model.md#grant-continuity) before any model trial. Check the actual action, recipient and fields before send and bind the answer to one execution. For DSH first prove the stable native workspace boundary. Never let a DSH failure change Pi admission.
5. **Admit additional experiences independently.** Reuse native guidance until each distinct benefit is demonstrated. Run [additional acceptance trials](quickstart.md#p3-independent-acceptance) before introducing names or defaults.

| User stories | Requirements | Acceptance and evidence |
| --- | --- | --- |
| 1 · two machines | FR-001–008 | SC-001, SC-002. L0 plan and report parity, L1 offline preparation, L2 two native instances. |
| 2 · Pi manual | FR-009–014 | SC-003, SC-004, SC-009. L1 argument and environment guards. L2 PTY, reload and paired measurements. |
| 3 · lifecycle | FR-015–019 | SC-002, SC-005. L1 interruption, original-context recovery, cross-root manual revocation races, marker conflicts, old IDs, exact probes and dual open audits. |
| 4 · worktree consent | FR-020–024, FR-029 | SC-006. L1 copies, siblings, cross-state and interrupted withdrawal. L2 simultaneous modes on one instance. |
| 5 · Pi smart | FR-025–030 | SC-004, SC-006–008. L2 isolated real host with simulated routing. Measure reviewer quality separately with explicit consent. |
| 6 · DSH | FR-009, FR-020–029, FR-031 | SC-004, SC-006–008. Independent L2 terminal baseline, native pending approval, cancellation and persistent session OFF. Evaluate reviewer quality separately. |
| All stages and 7 · other entries | FR-032–036 | SC-010, SC-011. L2 continuity, skills and review. L3 matched terminal and actual T3 evidence for orchestrated claims. |

## Evidence at planning time

- Pi continuous enforcement after provider loss retains the [historical FAIL / failed](../../docs/daily-presets.md#what-manual-confirmation-can-promise). The new manual preset itself is NOT RUN / unverified.
- Both new smart integrations are NOT RUN / unverified. Stable native DSH admission remains BLOCKED / unverified.
- Codex, AGY and T3 have no new admission from this plan. Preserve all existing evidence at its original scope. Publish no new capability inferred from a diagnostic, a lower test tier or this document.

Follow the [task dependencies](tasks.md#dependencies--execution-order) for implementation. Freeze the recipe name, revision, stable platform manifest and shared components before qualification. A smart entry needs a manual result matching those shared inputs and its own smart result for the selected reviewer. Record the two modes separately. A changed reviewer or reviewer-only component requires fresh smart trials. Keep separately consented reviewer measurements outside the credential-free L2 suite.
