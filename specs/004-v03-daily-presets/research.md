# Research decisions for daily presets

**Scope**: Phase 0 for [spec 004](spec.md), 2026-12-19. Local implementation references refer to `9d2b46c`. The [proposal](../../docs/daily-presets.md) records the earlier isolated trials. The decisions below resolve design questions. Host admission still depends on observed behavior.

## 1. Which versions can supply evidence?

**Decision** — Freeze the latest official stable artifact on each tested OS and architecture when starting qualification. Record its channel, identity, digest, runtime, loader, components, entry and date. Repeat qualification for a changed tuple. Never fetch an update during setup or daily use.

| Target | Planning evidence | What still needs qualification |
| --- | --- | --- |
| Pi | [Official 1.10.0 release](https://github.com/earendil-works/pi/releases/tag/v1.10.0). The [adapter](../../src/sheba/hosts/pi.py) still uses 0.85.1 for several different capabilities. | Dedicated terminal, component loading, prompts, display and exact metadata probes. Retain the earlier version's evidence separately. |
| DSH | [0.3.0-rc.4](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.4) is a prerelease. The [adapter](../../src/sheba/hosts/dsh.py) has no admitted native version, digest or default root. | Stable original artifact, isolated root, CLI and TUI behavior before any approval trials. Wrapper or RC remains blocked. |
| Codex | [0.179.0 release](https://github.com/openai/codex/releases/tag/rust-v0.179.0). Prior app-server trials used 0.178.0. | Fresh standalone and shared-process evidence, including state continuity. |
| AGY | The [proposal snapshot](../../docs/daily-presets.md#6-host-and-feature-gates) recorded 1.6.1 for Linux amd64. That manifest was not independently reproduced here. | Verify each platform via the official channel. Separate terminal from ACP. |

**Rationale** — The Pi version constant participates in resource and write decisions. Split acceptance by purpose before admitting another release. Preserve the [separate native write gates](../../docs/DESIGN.md#73-safe-native-file-sync-3-way-drift-protection--3-rule-recovery).

**Alternatives considered** — A single global version bump could confer untested capabilities. Rolling downloads break repeatability. A prerelease or a local wrapper cannot establish a native host contract.

## 2. How should preparation and observation share a decision?

**Decision** — Use a pure planner over safely read snapshots. Construct one complete, transient Machine profile in the explicitly selected invocation. Preserve the normal precedence, visibility and final-authorization code. Derive preparation eligibility, launch readiness and runtime evidence separately. Compare a canonical, secret-free plan digest at commit.

**Rationale** — [check](../../src/sheba/cli.py) uses `--entry` to label evidence and calls host observation. [Launch](../../src/sheba/shims.py) may execute a binary or allocate resources. Neither path can serve unchanged as an inert preset preview. The original [profile type](../../src/sheba/types.py) already expresses an instance and ordered selections. Validate user references before injecting the generated profile.

**Alternatives considered** — Persisting profiles in hand-written TOML makes removal capable of breaking unrelated resolution and revocation. Calling the live observer for a preview violates FR-003. Inferring successful approval from a package name violates FR-029.

## 3. Who owns the executable and when can it run?

**Decision** — Publish one named launcher into a reserved directory using the existing exporter checks, marker and v1 manifest. Use a separate entry record as the only activation point. Persist intent before publication and select the new binding by one replacement. Carry an installation ID through a dedicated private command into the common launch core. Hold the existing close-on-exec lock through each handoff.

**Rationale** — [v1 parsing](../../src/sheba/shim_state.py) rejects extra row fields. [Bulk export and launch](../../src/sheba/shims.py) enumerate other entries, publish scripts before the manifest and have early probe and public-launch paths. A script can exist without a completed installation. The new command must be rejected by old versions. An unknown option to the old `_launch` may instead reach the host.

**Alternatives considered** — A second owner conflicts with [Principle I](../../.specify/memory/constitution.md). Replacing the whole manifest can lose other entries. An alias alone lacks an independently withdrawable executable. A shared directory cannot protect presets against a legacy explicit prune. Treat that case as lost ownership.

## 4. How can grants, consent and recovery coexist?

**Decision** — Bind consent to the verified clone, a fresh grant generation and one verified worktree. Keep grant generations outside installation rollback. Retire them under the [ordered locks](data-model.md#grant-continuity) before managed grant changes and during sync after observed removal or replacement. Make explicit withdrawal independent of resolving the reviewer. Preserve an existing grant and its consents on a true no-op.

**Rationale** — [Grant edits](../../src/sheba/policy.py) replace scopes. A timestamp can recur after deletion. Linked worktrees share a clone grant. [Projection reconciliation](../../src/sheba/resources/projections.py) may fail before its grant callback. [Sync](../../src/sheba/state.py) can skip the projection step entirely. Use an independent retirement check, particularly when no projections exist. Keep normal projection cleanup in the same critical section and report failed cleanup.

**Alternatives considered** — Entry-local consent alone can survive regrant. Generations scoped only to a caller-selected state directory miss the [alternate-state revoke case](../../tests/test_resources.py). Require the Machine-level continuity check in the [data model](data-model.md#grant-continuity). Decline smart admission if continuity cannot be established. A resident revocation service would conflict with Sheba's handoff boundary.

**Cross-root coordination** — Two state roots have different lock files. Add a nonblocking [advisory lock](https://docs.python.org/3/library/fcntl.html#fcntl.flock) on the already verified Machine parent directory descriptor for operations sharing review authority. On 2026-12-19, an isolated Linux x86_64 probe used distinct regular state lock files and one shared directory. The second process could take its own state lock but found the shared directory busy. After the first process replaced itself with close-on-exec descriptors, the second acquired the directory while the new program was still running. This establishes only the local primitive. Require equivalent coordination for grant-dependent preset launches starting with manual Pi. Keep ordinary grants, withdrawal and public manual operation available when absent. A mixed deployment with older writers unaware of the witness cannot qualify.

**Failure evidence** — Use a persistent retirement marker beside the Machine file, independently of witness cleanup and [atomic grant updates](../../src/sheba/tomledit.py). A local Linux test alternated replacement of a disposable file between two synthetic contents. In 256 restorations, 175 matched a previously observed device, inode and nanosecond change-time triple. This demonstrates reuse on that filesystem only. Reject reliance on metadata alone for grant freshness. Store an entry change ID after removal so a preview from the previous lifecycle can never authorize reinstallation.

## 5. Which Pi package and display can be prepared offline?

**Decision** — Ship a first-party, event-driven Pi footer. Evaluate [gotgenes 53.0.0](https://pi.dev/packages/@gotgenes/pi-permission-system) for manual use. Accept an already prepared, exact local tree against a release manifest. Load only local entries from that tree and the bundled display. Require a dedicated instance with matching rules. Keep classification out of the manual process.

**Rationale** — Prior isolated trials found that gotgenes continued asking for the tested write after losing the rule file. Both it and pi-kit permitted a write after losing the entire extension on reload. This remains **FAIL / failed** for continuous enforcement. Measure effects independently. [Pi's trust controls](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/security.md) and per-action confirmation have different scopes. [Pi help](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/main.ts#L900-L920) can discover extension flags. Prove zero approval requests for exact native probes in a clean isolated HOME separately from terminal startup. Never inject a reviewer into probes.

**Alternatives considered** — Runtime installation changes user state and can run package scripts. A general-purpose footer plus an observer duplicates lifecycle responsibilities. Replacing built-in tools or supervising Pi would expand scope. An unobservable readiness failure keeps the candidate experimental.

## 6. Where can an approval model decide?

**Decision** — Admit separately per host, manual baseline, review route and allowed action. Require pre-disclosure filtering and a second check at actual execution. Keep the native human route. Reject unsupported combinations before publishing a working entry.

**Rationale** — [Pi extension events](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/extensions.md#tool_call) allow input mutation. An earlier prompt alone cannot bind final arguments. For Pi evaluate [classifier 0.7.2](https://github.com/TacoTakumi/pi-permission-classifier/blob/v0.7.2/README.md) with gotgenes. For DSH evaluate [Perry 0.16.3](https://github.com/PerryLink/dsh-auto-review/blob/v0.16.3/CHANGELOG.md) only on eligible pending requests. The [previous fixed-version assessment](../../docs/daily-presets.md#host-decisions) identified incomplete intent, dynamic route changes, missing risk levels and unbounded reviewer reads. These remain negative tests. Neither plugin pair has qualified.

**Alternatives considered** — A model-only gate loses the manual baseline when disabled. Treating every pending prompt as eligible permits disclosures for human-only actions. [DSH experimental Auto](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/experimental/auto-review/README.md) changes the access boundary. No implicit reviewer, second model, unlimited retry or custom approval service.

## 7. What makes the other entries worth offering?

**Decision** — Keep Codex native guidance pending stable instance and fresh-task evidence. Test public extra roots only with a cooperating client owning the complete list. Test AGY and T3 separately. Reuse [ReviewBridge v1](../../docs/DESIGN.md#52-neovim-ai-diff-review-plugin-interface-reviewbridge-v1) for full review. Keep third-party skills opt-in and local until redistribution notices and invocation behavior qualify.

**Rationale** — [Historical Codex comparisons](../../docs/daily-presets.md#6-host-and-feature-gates) distinguished process-local visibility, shared home state and retained history. Moving a skill changed other processes and removing it did not reliably clear discovery. A resumed task can still resend old content. A terminal cannot prove an orchestrator's approval behavior.

**Alternatives considered** — No shared-directory toggling, private resources in shared daemons, placeholder aliases or implied delegation from workflow text. OMP has no delivery or cleanup work.

All design questions have a decision and failure outcome. Missing operational evidence limits availability. It does not authorize a weaker fallback.
