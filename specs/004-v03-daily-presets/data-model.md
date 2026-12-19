# Data model and state transitions

This is a proposed local storage contract for [spec 004](spec.md). The [constitution](../../.specify/memory/constitution.md) applies throughout. All examples use logical identifiers. No release ships user state.

## Roots and invariants

`DATA` denotes `$XDG_DATA_HOME/sheba` and `STATE` denotes `$XDG_STATE_HOME/sheba`, with Sheba's normal fallbacks. `V1` is `STATE/v1`. `P` is `V1/presets`. `MACHINE` denotes the validated parent of the Machine configuration. Preserve the existing three configuration layers. Generated records describe installed choices and authorization evidence. Only the three layers can provide host bindings.

| Location | Owner and meaning |
| --- | --- |
| Wheel resources under `sheba/presets/catalog/` | Portable recipe, release manifests and first-party display source. No downloaded packages or machine choices. |
| `DATA/presets/objects/<tree-digest>/` | Verified immutable public component tree, including notices. No credentials, sessions, private projections or policy. |
| `DATA/preset-bin/<name>` | Stable owner-executable launcher for one installation. |
| `V1/shims.json` | Existing sole source of script ownership. Keep the closed v1 schema. |
| `P/<name>/entry.json` | One atomic record selecting a binding, worktree choices and any incomplete operation. |
| `P/<name>/bindings/<digest>.json` and `P/<name>/consents/<id>.json` | Immutable local inputs referenced by the active entry. Unreferenced files confer no authority. |
| `P/policy/<host>/<instance>.json` | Independent operator choice bound to one instance root. |
| `P/grants/<clone-id>.json` | Current consent generation and binding to the live grant. Independent of recipe rollback. |
| `MACHINE/preset-grants/<clone-id>.json` | Continuity witness for a clone enrolled in smart approval, shared by alternate state roots using this Machine file. No grant authority. |
| `MACHINE/.sheba-retired-<clone-id>` | Independent owner-only revocation fence beside the Machine file. Presence blocks every generation of this clone until reconciliation. No grant data or payload. |
| `STATE/state.lock` | Existing nonblocking exclusive lock with close-on-exec. No lock creation by preview, declined changes or diagnostics. |

Use private 0700 directories, 0600 record files and 0700 launchers. Keep original artifact modes in the manifest, granting execution only where explicitly approved. Use [safe local I/O](../../src/sheba/safeio.py) through authorized directory descriptors, no-follow traversal and ownership, type, mode, link-count and identity rechecks. Reject escapes, links, unexpected files, protected names and overlaps with repositories, native roots, exports or projections. Never scan host homes to locate artifacts. Read only allowlisted public configuration fields. Installation and policy files stay outside Git.

New JSON records use closed objects, UTF-8, `schema_version: 1`, unique keys, bounded reads, exact types and finite numbers. Reuse `ID_RE`, secret-label checks and canonical path handling. Generate installation, consent, operation and generation IDs independently from 128 random bits, rendered as 32 lowercase hex characters. Use SHA-256 hex for file and plan digests. Model directory identity as canonical path plus device and inode. A file also needs content digest, owner, type and mode. Store only validated local paths, IDs, fingerprints and approved metadata. Never include private URLs, secret values, raw tool inputs, message bodies, reviewer conversations or manual review text.

## Entities and relationships

### Recipe and component manifest

- **RecipeRevision** has `name`, `revision`, `host`, terminal entry kind, allowed modes, default mode, required roles by mode, compatible manifests, minimal restrictions and UI policy. Key by name and exact revision. Revision 1 of `pi-lite` offers manual only. No entry may automatically advance its revision.
- **ComponentManifest** binds host version and artifact digest, platform, architecture, runtime and loader identities, component names, versions, entry points in load order, complete transitive tree, peer constraints, allowed modes, notices and expected rule digest. A smart manifest also specifies allowed actions, fields, review deadline, per-turn ceiling and fallback. A candidate lacking a qualified manifest cannot activate.
- **ComponentObject** has a canonical relative-path inventory, type, byte count, executable flag and file digest for every member. Hash the sorted inventory and verify actual bytes on import and launch. Reject duplicate paths, extra peers, second copies of the host SDK and unsupported native dependencies. The source supplies bytes only. Release metadata fixes the expected tree independently of the source. No network resolution or install hooks.

### Local policy and binding

- **InstancePolicy** records `host`, `instance_id`, verified root identity, unique decision ID and `requirement` in `assistance-ok | mandatory`. Absence, invalid identity, invalid ownership or unknown value is blocking. A human may establish a missing assistance decision after the warning on first setup. Never overwrite a current decision by apply or recovery. Withdrawal remains available. Both proposed modes require accepted assistance. Losing this record cannot be repaired from a recipe.
- **LocalBinding** identifies one installed revision, its host and binary identity, instance ID and root identity, selected coding-model reference and provenance, approved role-to-object references, rule fingerprints and admissible modes. Compile an in-memory Machine `ProfileConfig` only when that named entry is explicitly selected. Re-resolve the live model, policy, plugins and final working directory at launch. Do not persist private resource material. A binding can describe both component sets. Only the selected worktree's mode determines which set loads.
- **WorktreeKey** derives from a verified clone ID, canonical common-directory identity, worktree root identity, Git admin directory identity and valid reverse registration. For main worktrees check the real `.git` directory. For linked worktrees check both pointers. Use [Git inspection](../../src/sheba/git_identity.py) including the broken-marker distinction. A copied grant fails authorization. A different registered sibling starts manual. Keep a safe local identity hint so an identity change at an enrolled path is diagnosed as stale, never inherited.
- **Selection** is the worktree's reference to its committed consent. An absent selection is manual, including outside Git. An existing selection with any mismatch is stale and blocks that smart launch. Preserve stale references for explicit withdrawal. Revision or instance changes must enumerate affected selections and invalidate them before they can be reused, including when reverting to an older revision. Retain unaffected worktrees on a mode-only change.

### Entry and plan

**EntryRecord** has `name`, `change_id`, `installation_id`, `activation`, `launcher` (path, file identity, expected digest, Sheba executable), `binding`, `selections` keyed by worktree, and nullable `pending`. One entry belongs to one installation. The existing manifest indexes the canonical bin directory then launcher name, with fields `name`, `host`, `profile`, `sha256` and `sheba_bin`. Never add installation or consent fields to that row. Activation and valid ownership are both required.

**ChangePlan** is an ephemeral snapshot for apply, remove or recovery. Include operation and selectors, cwd identity, policy, host, bindings, component identities, verification outcome, availability, affected selections, installed state, targeted script and row, relevant grants, current action and expected result. Represent initial absence separately from a retired entry. Bind the current installation and `change_id`, including a retired ID. The acceptance digest covers the normalized effective inputs and ordered changes including relevant evidence IDs. Serialize deterministically with sorted object keys, stable list order, UTF-8, no insignificant whitespace and no volatile clocks, random future IDs or display labels. Hash only non-secret data, using route fingerprints and presence flags. The digest detects stale plans. It grants no authority.

**PendingOperation** records operation ID and kind, installation ID, accepted digest, current and proposed binding references, expected before/after row and file identities, publication phase and which choices must be withdrawn. Stage a launcher in the trusted destination filesystem and capture its identity before publishing that name. An interrupted smart opt-in never gains consent through recovery. Only the activation replacement commits the selection. No full old manifest, Machine file, grant or old consent set may be replayed.

## Entry lifecycle

| Starting state | Ordered change under the common lock | Interruption and retry |
| --- | --- | --- |
| Absent | Verify confirmed inputs. Record `preparing`, publish the staged script without replacement, merge only its v1 row, then replace the record with `active`. | Before activation all launches fail. Match both identities and recorded step. Resume only a confirmed still-authorized manual change or undo provably owned partial output. |
| Active | Keep the same script and installation ID. Write pending intent with the old binding still active. Commit new binding and valid selections together. | Old selection works only while still authorized. Discard uncommitted smart choices. Never replace the prior binding with an incomplete candidate. |
| Active, changing to manual | Atomically remove that worktree's consent reference ahead of cleanup. Preserve siblings. | A committed withdrawal is final. A missing reviewer, missing grant or unusable manual setup cannot prevent withdrawal. Show blockers on future launches. |
| Active or partial, removing | Record `disabled` with cleanup intent and no selections first. Remove the owned unchanged launcher, then its matching row, then finish retirement. | Disabled means no handoff, including metadata. Complete cleanup forward. A repeated removal of a retired entry is a no-op. |
| Unexpected file or row | Preserve third-party changes and report the precise conflict. | Stop cleanup. Owner reconciles and repeats removal. If both objects vanished, confirmed removal retires the record. If only the proven row remains, remove just that row. |
| Retired | Retain a minimal disabled record. Reinstallation allocates a new ID. | Stale scripts and previews cannot authorize another installation. |

On every committed entry transition generate a fresh `change_id`. After cleanup retain only the schema, name, disabled status, retired installation ID and change ID. No references or pending work remain. Repeated removal preserves this record. Use the same rule after unwinding a published partial installation. Only a name with no prior state has an absent precondition. An earlier preview made before install and removal must fail even if all user-visible files look the same.

Preflight names and all alias conflicts before staging. A refusal, invalid declaration or unchanged plan does no writes. On mutation, stage immutable objects outside the launch path only after acceptance, then lock, re-read and compare the confirmed inputs. Persist intent before any visible change. Merge by target row into the latest manifest. Check for an already-applied after-state as well as the before-state. If neither matches, preserve the evidence and block. A different Sheba executable location requires removal and reinstallation. Keep shared, hand-edited or potentially live objects. Cleanup does not require scanning sessions. Native ledger recovery stays independent.

## Grant continuity

**GrantGeneration** has a fresh opaque ID, clone identity, grant fingerprint (normalized scopes, identity and timestamp), originating state-root identity and a reference to its **Machine witness**. The witness binds that clone, Machine location, state-root identity and generation. It stores no lookup path to follow into another state tree. A missing, mismatched, unsafe or unreadable record prevents smart use. Both records are checked against the live grant. The witness is a proposed extension to the [initial design](../../docs/daily-presets.md#consent-and-reversal) to cover the same Machine file used with multiple state roots.

**Lock order.** Keep `state.lock` as the sole state transaction lock. For coordination across state roots, take an additional nonblocking exclusive advisory lock on the already verified Machine parent directory descriptor, always after the local state lock. No second lock file. All participating grant changes (including first enrollment and regrant), observed removals in sync, consent changes, activating recovery and smart handoffs use this order. Re-read the Machine binding, witness and state after acquisition. Hold both through the last mutation or successful exec, with close-on-exec set. Never acquire a foreign state lock, call out to a host or wait for input while coordinating changes. Contention returns 4 before any change. Scope this contract to cooperating versions on qualified local filesystems. Without the primitive, preserve ordinary grant and revocation behavior and withhold smart enrollment and use.

**Revocation fence.** While holding both locks and before attempting witness cleanup, create an independent, exclusive 0600 retirement marker (schema version, fixed Sheba kind, clone ID and fresh operation ID) beside the Machine file for the affected enrollment. This path is independent of both state roots and of the witness subdirectory. Presence, an unsafe object or an indeterminate lookup denies all smart use and renewed authority for that clone. Never replace an unexpected file. Verify marker format, owner, mode, expected clone, single link and identity before treating it as owned. An unverifiable marker stays in place. A crash at this point may disable review early, which is safe. Keep the marker across restarts while cleanup is pending. Never infer a grant incarnation from a timestamp or a reused file identity.

The two invalidation paths are independent. If marker publication fails, still retire the witness directly. If witness cleanup fails, the marker blocks both the old generation and identical grant fields restored in a later Machine file. Only clear an owned marker after verifying witness retirement and finishing or reconciling the grant mutation. A retry under both locks may finish this work. It must never reissue the previous generation. No-op grants and unrelated clones leave valid choices alone.

Revocation of the grant itself must remain possible even if both mechanisms report errors. Report an incomplete withdrawal separately from actual grant removal. Each path to a subsequent grant must first retire any remaining witness and reconcile the fence. A storage failure that prevents **both** durable invalidations followed by external restoration of the entire prior authority state cannot be distinguished locally. Do not claim protection against that rollback. Withhold smart qualification where an independently durable invalidation cannot be demonstrated.

1. Use one authoritative state root for smart selections of a clone. Establish the witness with exclusive creation only on separately confirmed first consent. A second root cannot enroll against a live witness. An incomplete first enrollment leaves no active selection. A dangling witness must be retired before a fresh enrollment, without recreating its ID. On loss of an owner state tree, explicit revocation and fresh grant and consent are the recovery path. All sibling worktrees there can reuse the generation with independent consents. Existing grants need no TOML rewrite. A verified unchanged grant preserves the generation.
2. Before replacing a grant, revoke the witness and retire the corresponding local generation under `state.lock`. For an alternate root, invalidate the Machine witness without writing into a foreign state tree. An orphan generation alone never becomes authoritative. Recheck the witness immediately before a smart handoff. If the owner root cannot be established or exclusive coordination across roots cannot be demonstrated, block smart enrollment and launch for that combination.
3. For revocation, attempt permanent invalidation first. Even on failure, permit removal of the grant, report incomplete retirement and deny smart use without a live grant. When creating a grant after absence, require verified retirement of any old witness before writing it, even if a previous operation reported failure or crashed. The fence also applies after an external grant restore. Never reconstruct a witness from the old ID. A new grant needs fresh consent. A replacement that would add authority stops if retirement fails.
4. In [grant handling](../../src/sheba/policy.py) make this check independent of opening an entry or reading a reviewer. Do not rely exclusively on the callback after projection validation. Preserve the existing projection reconciliation and private-data cleanup under the same lock. If cleanup fails, report exactly which removal committed and keep affected use blocked pending reconciliation. Never report a failed Machine mutation as revoked.
5. In [sync](../../src/sheba/state.py) reconcile observed grant removals even with no resource projections. Acquire the common lock once and re-read live grants. Preserve the no-state fast path when there is no enrollment or projection state. Verify interruption before and after each retirement and grant commit, including a recreated timestamp and scope. An external edit undone before observation is outside the guarantee.

## Consent, decisions and evidence

**ReviewConsent** binds an installation ID, binding, worktree, clone, generation, instance and policy identity, component and rule digests, explicit review provider/model and destination fingerprint, allowed actions and field categories, timeout, per-turn cap, fallback and confirmation time. A scope change invalidates it. An immutable consent object becomes effective only via its entry reference. Consent covers new launches until withdrawn or invalidated. Existing processes operate within the snapshot at handoff. They must be cancelled and exited separately.

**PendingDecision** is transient host state. Key it by session, turn, unique request, working directory, tool, final arguments and targets, instruction and policy identity, expiry and route. A decision is single-use, terminal on cancellation or refusal, and invalid after change. See the [approval contract](contracts/approval.md). No persistent execution tickets, model payloads or session history.

**QualificationEvidence** records host, version, artifact, platform, component and rule set, instance type, entry, scope, capability, test tier, date, trial label, test status, capability state and redacted observations. Preserve observed reviewer separately from requested reviewer. Counts, cost and latency are optional only when unknown and explicitly marked as such. Evidence does not authorize future operations.

## Field references

The task list uses `Entity.field` for the following logical fields. Each entity links to its governing definition. These names also identify facts described in prose, nested values and derived checks. They do not prescribe additional stored keys, change the v1 row or require persisting transient decisions.

| Entity | Fields |
| --- | --- |
| [Record](#roots-and-invariants) | `schema_version` |
| [DirectoryIdentity](#roots-and-invariants) | `path`, `device`, `inode` |
| [FileIdentity](#roots-and-invariants) | `path`, `device`, `inode`, `digest`, `owner`, `type`, `mode` |
| [RecipeRevision](#recipe-and-component-manifest) | `name`, `revision`, `host`, `entry_kind`, `allowed_modes`, `default_mode`, `required_roles`, `compatible_manifests`, `restrictions`, `ui_policy` |
| [ComponentManifest](#recipe-and-component-manifest) | `host_version`, `artifact_digest`, `platform`, `architecture`, `runtime`, `loader`, `names`, `versions`, `entry_points`, `dependency_tree`, `peers`, `allowed_modes`, `notices`, `rule_digest`, `allowed_actions`, `fields`, `deadline`, `per_turn_limit`, `fallback` |
| [ComponentObject](#recipe-and-component-manifest) | `path`, `type`, `byte_count`, `executable`, `digest`, `tree_digest` |
| [InstancePolicy](#local-policy-and-binding) | `host`, `instance_id`, `root`, `decision_id`, `requirement` |
| [LocalBinding](#local-policy-and-binding) | `revision`, `host`, `binary`, `instance_id`, `root`, `model`, `provenance`, `roles`, `rule_fingerprints`, `modes` |
| [WorktreeKey](#local-policy-and-binding) | `clone_id`, `common_dir`, `root`, `git_dir`, `reverse_registration`, `identity_hint` |
| [Selection](#local-policy-and-binding) | `worktree`, `consent` |
| [EntryRecord](#entry-and-plan) | `name`, `change_id`, `installation_id`, `activation`, `launcher`, `binding`, `selections`, `pending` |
| [Launcher](#entry-and-plan) | `path`, `identity`, `digest`, `sheba_bin` |
| [ShimRecord](#entry-and-plan) | `name`, `host`, `profile`, `sha256`, `sheba_bin` |
| [ChangePlan](#entry-and-plan) | `operation`, `selectors`, `cwd`, `policy`, `host`, `bindings`, `components`, `verification`, `availability`, `affected_selections`, `installed_state`, `installation_id`, `change_id`, `script`, `row`, `grants`, `action`, `result`, `evidence_ids`, `changes`, `digest` |
| [PendingOperation](#entry-and-plan) | `id`, `kind`, `installation_id`, `accepted_digest`, `current_binding`, `proposed_binding`, `before_row`, `after_row`, `before_file`, `after_file`, `phase`, `withdrawals` |
| [GrantGeneration](#grant-continuity) | `id`, `clone`, `grant_fingerprint`, `state_root`, `witness` |
| [GrantFingerprint](#grant-continuity) | `scopes`, `identity`, `timestamp` |
| [MachineWitness](#grant-continuity) | `clone`, `machine`, `state_root`, `generation` |
| [RetirementFence](#grant-continuity) | `schema_version`, `kind`, `clone_id`, `operation_id` |
| [ReviewConsent](#consent-decisions-and-evidence) | `id`, `installation_id`, `binding`, `worktree`, `clone`, `generation`, `instance`, `policy`, `components`, `rules`, `provider`, `model`, `destination`, `actions`, `categories`, `timeout`, `per_turn_limit`, `fallback`, `confirmed_at` |
| [PendingDecision](#consent-decisions-and-evidence) | `session`, `turn`, `request`, `cwd`, `tool`, `arguments`, `targets`, `instructions`, `policy`, `expiry`, `route` |
| [QualificationEvidence](#consent-decisions-and-evidence) | `host`, `version`, `artifact`, `platform`, `components`, `rules`, `instance_type`, `entry`, `scope`, `capability`, `tier`, `date`, `trial`, `test_status`, `capability_state`, `observations`, `requested_reviewer`, `observed_reviewer`, `counts`, `cost`, `latency` |
