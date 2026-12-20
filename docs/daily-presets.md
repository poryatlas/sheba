# Daily presets for Sheba

**v0.3 supplement · implementation snapshot 2026-12-20 · base `cb8c3b2`**

**The CLI is available. No daily launcher has passed release qualification.** The first read-only checks are `sheba preset apply pi-lite --dry-run --json` and `sheba doctor --preset dsh-lite --json`. Inspect the blockers even on exit 0. Keep the existing native entry. A verified local source alone cannot unlock an unqualified combination.

The examples below describe the intended experience once a matching release is admitted. See [observations](#observations-on-2026-12-20) and the [validation guide](../specs/004-v03-daily-presets/quickstart.md) for what was actually exercised. The [product contracts](DESIGN.md), [constitution](../.specify/memory/constitution.md) and [release gates](../ROADMAP.md) still govern. This work assigns no package version and leaves v0.4 for `sheba.nvim`.

## 1. What a user should get

Prepare **one Pi terminal entry** on a laptop and a workstation. Use `pi-lite` in either terminal. See the model, branch, remaining context and requests for confirmation. Keep each machine's own Pi instance, model routes and permissions. Remove the entry from either machine without disturbing native `pi`, the other machine or hand-written Sheba configuration.

The supplement also defines [smart approval for Pi and DSH](#4-smart-approval-for-pi-and-dsh). A user can delegate selected low-risk decisions to an explicitly chosen reviewer in one worktree. Manual confirmation is the default. Each host must qualify independently, so Pi manual approval can ship first.

| Profile | Intended difference | Delivery |
| --- | --- | --- |
| clean | Zero additions from the preset. Existing host, project and orchestrator resources can still be present. | Use the existing entry as a comparison where appropriate. No new alias. |
| lite | Single-agent coding. Pi revision 1 adds a responsive footer and manual prompts. It adds no classifier, skills, MCP servers, rules or background services. | Standalone Pi first. DSH needs its own terminal baseline. |
| full | On request, review an exact diff, receive human annotations and return feedback to the agent. | Separate gate using [ReviewBridge v1](DESIGN.md#52-neovim-ai-diff-review-plugin-interface-reviewbridge-v1). No placeholder entry. |

These are independent flat profiles. Selecting a richer profile grants no additional authority. The machine operator controls whether assistance is acceptable. A machine requiring continuous enforcement cannot use either proposed approval mode without separate enforcement evidence.

### First use and return visits

A **recipe** is a versioned description of the components to select. An **entry** binds that recipe to one machine. The release ships the recipe and a first-party footer. The first candidate requires a trusted Pi binary, a dedicated configured instance and a verified local copy of the manual extension with its dependencies. Show exactly what is missing before asking for confirmation.

```sh
# Optional preview on either machine
sheba preset apply pi-lite --revision 1 --dry-run --json
# On the laptop
sheba preset apply pi-lite --revision 1 --instance personal
# On the workstation, using the same recipe
sheba preset apply pi-lite --revision 1 --instance work
# On subsequent days
pi-lite
sheba check --preset pi-lite --json
```

On a prepared machine, `sheba preset apply pi-lite` suffices when the binding is unambiguous. Interactive apply includes its own preview. First establish whether optional prompts are acceptable on this instance (§2). A typical installation confirmation then reads as follows.

```text
pi-lite · revision 1 · Pi interactive terminal · instance work
Adds       Adaptive footer and manual confirmation prompts
Limits     Reload can leave tools active without prompts
Requests   No approval model or background requests from the preset
State      Uses the work instance. A separate Pi login may be needed.
Changes    Creates one launcher and its local records. No new grants.
Continue?  [y/N]
```

Also show absolute paths, artifact versions and sizes, effective model provenance, changes in discovery, extra resources, conflicts and what remains unverified. On success print the exact executable path. If the directory is missing from PATH or a different `pi-lite` resolves first, offer the absolute command and optional shell instructions. Never edit shell files. On removal warn about any other command that could now win.

### Command contract

| Proposed interface | Result |
| --- | --- |
| `sheba preset apply NAME [--revision ID] [--instance ID] [--source DIR]` | Prepare or replace this entry. Omitted options retain the installed selection. On first use default to the packaged manual revision. `--source` names an already prepared local artifact tree. |
| Apply options `--approval manual` or `--approval smart --review-model ID`, with optional `--cwd DIR` | Select the approval mode for the target worktree, defaulting to the invoking directory. Reject a reviewer without smart mode. See §4 for consent and withdrawal. |
| `sheba check --preset NAME [--cwd DIR] [--json]` | Resolve the installed entry and its terminal restrictions for the chosen directory. `doctor` shares the result. Reject conflicting host/profile selectors. Keep `--entry` as an evidence label. |
| `sheba preset remove NAME` | Disable this installation and all its smart selections first, then withdraw its unchanged launcher and ownership row. Repetition is safe. |
| `sheba preset recover NAME` | Reconcile only the recorded incomplete operation. Existing native `sheba recover` retains its own scope. |

All three mutations accept `--dry-run` and `--json`. Dry run and preset diagnostics perform no writes, create no locks and run no host, extension, installer or network request. Use existing evidence and locally verifiable identity, reporting dynamic facts as unknown. An interactive refusal cancels without writes. For automation, require `--accept-plan DIGEST` from the matching preview. JSON output alone never consents. Recheck inputs under lock before any publication. A no-op leaves launcher, configuration, manifest and state bytes and timestamps unchanged.

Keep the [v1 check fields](../src/sheba/cli.py) and types intact. Only preset checks add the `preset` object. This excerpt omits unrelated fields. The entry is installed, but the selected clone lacks a grant.

```json
{
  "schema_version": 1,
  "host": "pi",
  "effective_cwd": "/work/project",
  "preset": {
    "id": "pi-lite",
    "revision": "1",
    "instance": "work",
    "approval": "manual",
    "activation": "active",
    "launcher": "verified",
    "launch": "blocked"
  },
  "runtime_observed": {"status": "unverified", "evidence_received": false},
  "blockers": ["grant_required:model:work"],
  "next_action": "Review the clone grant for model work, then run `sheba check --preset pi-lite --cwd /work/project --json`."
}
```

A mutation preview also returns `can_apply`, a redacted change list and, only for an actionable plan, its digest. Bind the digest to operation, entry, revision, binaries, resolved paths, components, configuration fingerprints, current state, target identities and relevant authorization. Exclude secret values. Report one safe next command. Readable plans can return 0 with blockers. Use the [existing exit codes](DESIGN.md#71-observation-contract-sheba-check--sheba-doctor--semantic-exit-codes) for actual failures, including 2 for invalid or colliding declarations, 3 for missing bindings, 4 for denial, incomplete confirmation, drift or pending work, 5 for an unavailable host and 6 for I/O failure.

## 2. Portable selection and local authority

1. **Portable.** Share the recipe ID and exact revision in team setup instructions alongside existing Global model and public resource IDs. Revision 1 fixes component roles, supported platform manifests, policy expectations, UI layout and permitted entry type. No executable downloads or extra TOML layer. Resolve the same revision separately on each machine.
2. **Machine.** Bind an existing trusted instance and model references. Resolve local artifacts, paths, grants and policy independently. The laptop may use a public route. A private workstation route still requires the correct clone grant. Show missing scope without rewriting the user's grants. A scoped grant command can replace an earlier selection.
3. **Project.** Keep the [existing two-phase resolution](DESIGN.md#visibility-copy-safe-clone-grants--two-phase-resolution). Only this explicitly invoked entry materializes the flat [profile](../src/sheba/types.py) in the Machine layer. Revalidate all references. Reject collisions with hand-written IDs. Keep generated names out of project declarations and clone overrides. Projects cannot install components or change the approval provider.

The first candidate accepts only combinations that need no skill, rule or MCP projection. If normal resolution would add an incompatible resource or another extension, report its source and block that entry. Preserve the user's original selection elsewhere. This avoids creating projections that old `sync` cannot associate with a configured profile. Retain stricter discovery and endpoint policies. The v0.3 parser lacks the experimental `external_discovery` field. Express restrictions through verified adapter behavior or block the combination.

### Local approval requirement

The base Machine schema has no mandatory-approval field. For this proposal the machine operator declares the requirement once per host instance. Store it in an owner-only local record at `$XDG_STATE_HOME/sheba/v1/presets/policy/<host>/<instance>.json`, independent of recipe revisions. Bind it to the host, Machine instance ID and verified root identity. Only the local operator can supply this decision. A recipe, project, grant or installation confirmation cannot set or weaken it. Sheba cannot infer an organization's requirements from the host.

- **Unknown.** Missing or mismatched identity blocks activation and ordinary launch. On first use the operator can explicitly accept optional prompts after seeing the reload limitation. Stage that choice until installation is confirmed. Under lock, create the `assistance-ok` record only if still absent, then recheck it before activation. Automation requires a preconfigured record. A dry run only reports the missing decision.
- **Mandatory.** Refuse this candidate even when all components are present. Preserve stricter host restrictions. A user who cannot determine the applicable policy should leave the choice unset.
- **Assistance accepted.** Recheck the live record and instance identity under the common lock at apply, any recovery that would activate an entry, and every ordinary launch. A malformed or untrusted record blocks use. Never roll this decision back with a recipe. Withdrawal remains available regardless of policy.

The operator can provision `mandatory` independently or withdraw acceptance by removing the local record. Show its exact path and current value in diagnostics. Apply and recovery never overwrite a policy, and recovery cannot recreate missing acceptance. Changes affect subsequent handoffs. Already-running hosts must be restarted. Accepting optional prompts grants no permission to send data to a reviewer.

### Component preparation

Use the release's independently verified component manifest. Include host and loader versions, OS and architecture, extension version, exact entry point, dependency tree and file digests, permitted modes, peer dependencies, license and notices. Treat any supplied tree as untrusted until verified against this manifest. An external maintainer or host package manager supplies the offline tree. Sheba publishes no third-party npm lock.

Import only verified public components into immutable, digest-addressed directories under `$XDG_DATA_HOME/sheba/presets/objects/`. Follow [safe local I/O](DESIGN.md#72-threat-model-safe-local-io--secret-boundaries). Reject overlaps with Git, native instances, exports and projections, links, unexpected files, incompatible peers and duplicate Pi SDKs. Test cold offline restoration with empty caches, install scripts disabled, the TypeScript loader and actual parser initialization. Keep third-party notices with the artifacts.

Require a separately prepared Pi instance with matching manual rules. If absent, show the required instance setup and the corresponding local source or policy mismatch. No implicit login, account copying, native settings writes or runtime package installation. Daily launch uses the pinned local inputs offline. Any shared native write remains subject to independent per-target admission.

Smart mode uses the same verification and offline preparation process for the extra reviewer component. Select the exact local components and rules at launch. Test simultaneous manual and smart processes without changing shared native settings. If the host cannot isolate the two choices, block smart mode on that instance. Missing components at launch are setup failures. Human fallback in §4 applies only to a running, verified approval path.

## 3. Terminal launch and manual approval

**Before handoff.** A preset script carries a public name and installation ID through a dedicated internal command, then uses the existing [launch core](../src/sheba/shims.py). An older CLI must reject the unknown command before forwarding arguments. Preserve recursion detection and exact help/version passthrough. For every handoff, including these probes, hold `state.lock` from the final check of active status, installation ID, launcher ownership and trusted binary identity through `execve`. Valid probes still run before project configuration and grant checks, with the fixed minimal environment and no extra stdout.

For ordinary starts require interactive stdin and stdout. Reject print, JSON, RPC, project trust overrides, injected extensions, conflicting profiles and unsupported subcommands. Authorize the final working directory, caller arguments, ordered extension sources, dependencies, model and endpoint. Apply clone identity, grant and environment filtering exactly as for other launches. Recheck current activation and authorization under `state.lock` through handoff, including public launches without projections. The current fast path for those launches needs a preset-specific check. Keep locks close-on-exec and add no supervisor.

For manual Pi the adapter must demonstrate that only the two selected local extensions load, with no package discovery, MCP or classifier. Test explicit local `-e` entries with `--no-extensions`, `--no-mcp`, offline mode and `--no-approve`. The last flag controls project trust. Check actual project instructions, saved parent trust, session location and override behavior independently. If an endpoint lock rules out active extensions, keep the lock and refuse this entry.

### Terminal footer

Use one first-party [Pi footer extension](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/extensions.md) via `setFooter`. Preserve native input handling. Use themed text without requiring a patched font.

```text
model · high · provider     waiting for confirmation                repo / topic
context 32k / 128k   25%    [==========                              ]  tools 1
in 24k   out 8k   cache read 60%   estimated cost --   elapsed 12m
```

At 120 columns and above use three rows. At 70–119 use two, omitting the long bar and secondary totals. Below 70 use one, prioritizing model, effort, activity, approval uncertainty and context pressure. Measure terminal cells and preserve wide characters. Use host counters and branch notifications. Show unknown costs as `--`, omit unsupported rates, unregister listeners on reload, and add zero Git subprocesses, polling, transcript reads or model requests.

### What manual confirmation can promise

Prefer [gotgenes 53.0.0](https://www.npmjs.com/package/@gotgenes/pi-permission-system/v/53.0.0) for evaluation. Require an empty authorizer chain, no classifier, no auto-approve, no remembered broad grants and no additional payload logging. Test a narrow ordinary read allowance, explicit refusal for sensitive targets and confirmation for writes, edits, commands and unknown tools. Publish coverage only for verified actions. Keep automatic decisions off.

In isolated Pi 1.10.0 terminal trials, gotgenes still prompted for a synthetic write after loss of its rules file. The lighter pi-kit candidate did not. **Both allowed a write without a prompt after the extension itself disappeared and Pi reloaded.** The gotgenes failure reproduced through the merged launcher. The earlier trial measured file presence per round. It cannot establish how many times the operation executed.

| Condition | Required experience |
| --- | --- |
| Extension missing or invalid before launch | Block the entry and identify the missing component. No fallback. |
| Configured, waiting, unknown or stale | Use current public events only. Clear stale state on reload or session replacement. If readiness cannot be confirmed, show “Manual prompts unverified. Restart Pi.” |
| No dependable indication after a failure | Keep the combination experimental. Never label this continuous protection. |
| Machine policy requires mandatory approval | Block preparation and launch. Reconsider only after every unauthorized action is shown to have zero effects, including during reload and session changes. |

A distinct synthetic tool that implemented its own confirmation disappeared from model declarations when its provider was missing. That experiment established no guarantee about native writes. A new general execution framework is outside this supplement.

## 4. Smart approval for Pi and DSH

**Goal.** Reduce interruptions on already authorized work while preserving the operator's limits. The host and its extensions own each decision. Sheba prepares the components, checks the final launch and explains the outcome. Its shim exits at handoff and cannot supervise later tool calls. Every runtime requirement below is a condition for admitting a particular host, extension and reviewer combination.

### Choosing a mode

In `manual`, the existing rules and human prompts handle pending requests. No approval model loads or receives data. In `smart`, one approved model may answer a limited subset of those requests. The coding model, native sandbox and hard denials stay unchanged. The modes are independent of profile tier and use the same launcher.

Pi revision 1 stays manual-only. These examples assume a separately qualified Pi revision 2 and an existing model binding called `review-small`. Selecting smart on an incompatible revision reports the required revision without installing it.

```sh
sheba preset apply pi-lite --revision 2 --cwd /work/project \
  --approval smart --review-model review-small --dry-run --json
sheba preset apply pi-lite --revision 2 --cwd /work/project \
  --approval smart --review-model review-small
sheba check --preset pi-lite --cwd /work/project --json
sheba preset apply pi-lite --cwd /work/project --approval manual
```

The same interface reserves `dsh-lite` for a qualified interactive DSH profile. Until qualification, `sheba preset apply dsh-lite --cwd /work/project --approval smart --review-model review-small --dry-run` must explain the blocker without creating a launcher. Never substitute a different host, reviewer or access mode.

**Scope.** The installed revision and instance are shared by the entry on one machine. Approval choices are local to each verified Git worktree. A sibling worktree can share a [clone grant](DESIGN.md#visibility-copy-safe-clone-grants--two-phase-resolution) yet have no permission to send review requests. With no selection, including outside Git, use manual mode subject to the usual launch checks. A stale smart selection blocks that launch with instructions to reauthorize or switch to manual. Preview any other selections that a revision or instance change would invalidate.

For example, the workstation could show this separate consent prompt after a successful component check. The limits illustrate a trial policy.

```text
pi-lite · /work/project only
Duration    From next launch until withdrawn or invalidated
Coding      work-main (unchanged)
Review      review-small via work-gateway · additional cost unknown
May send    Current instruction, eligible tool arguments, paths and guidance excerpts
Limits      1 request per action, 3 per turn, 15 s per request
Fallback    Ask once on uncertainty. Stop if nobody can answer.
Stop any existing sessions separately. This choice affects new launches.
Allow these review requests? [y/N]
```

### Consent and reversal

1. **Resolve.** Require a verified clone grant for smart mode. Recheck the final worktree and its registration, the reviewer model and provider, plugin visibility, instance and endpoint restrictions in addition to the coding route. A wildcard grant cannot supply consent. Never issue or broaden a grant during setup. Reject implicit use of the chat model, raw endpoints and project-supplied reviewers.
2. **Explain.** Show separate coding and review routes by safe ID, the component changes, eligible actions, data categories, log policy, request limits, timeout, fallback and expected costs or unknowns. Include user instructions, tool inputs, paths and guidance excerpts when applicable. Leave payload logging off. Refuse unbounded data access or a route whose destination cannot be verified.
3. **Confirm.** Ask separately before enabling or changing disclosure. The first version requires local interactive consent. A plan digest, project trust, installation confirmation or previous grant cannot create it. Apply, check, discovery, startup and metadata probes make zero approval requests.
4. **Bind.** Under `state.lock`, commit the mode and consent reference together in the active entry. Bind consent to the installation ID, host and revision, local instance and policy identity, verified clone and worktree identities, current grant and consent generation, component and rule digests, reviewer route fingerprint and model, data categories, limits and fallback. Verify the worktree root and Git directory by canonical path and filesystem identity as well as the registration back-pointer. Keep owner-only consent records outside Git. Store no payloads, private URLs, credentials or session history. Omitted options retain only still-valid choices.
5. **Withdraw.** An explicit switch to manual retires the selected worktree's consent before any cleanup. It remains possible without the reviewer, its credentials or a valid grant. If manual prerequisites are missing, report that new launches are blocked. Removal disables every selection for that installation. A fresh manual process must exclude the reviewer and all its registrations. Tell users to cancel pending work, exit existing processes and restart. A reload alone is insufficient.

**Revocation across restarts.** A [grant timestamp](../src/sheba/policy.py) can recur after deletion. On first consent create a fresh random generation for the verified clone under `v1/presets/grants/`, independent of installations and rollback. Bind each worktree's consent to it. Bind a second witness beside the Machine configuration to the same grant fingerprint and owning state root. For cooperating writers, lock the local state first and then the verified Machine parent directory. Recheck the live grant identity, scopes, timestamp and generation under both locks through handoff. A missing or unreadable generation blocks smart use.

Before committing a changed grant, including a regrant or revocation, retire any existing generation under those locks. Persist a retirement marker independently of removing the witness. Also retire the generation when `sync` detects removal or replacement. An unchanged grant preserves it. This applies even without resource projections. A damaged entry cannot prevent revocation. If invalidation fails, still permit removal of authority, deny smart launches without a live grant and block regrant until the old generation is retired. Only fresh consent can create a new generation. No recovery may restore a retired generation or activate uncommitted consent. A worktree-only switch to manual clears its own reference atomically and leaves sibling selections intact.

**Revocation while running.** A process receives the scope approved at handoff. A change on disk governs subsequent launches. Warn that older processes can still send requests under their original scope. The runtime must check that each action still fits that scope. The [continuity protocol](../specs/004-v03-daily-presets/data-model.md#grant-continuity) cannot detect an external rollback before the first durable invalidation. If both the marker write and witness removal fail, a complete external restoration of the old grant and evidence is also indistinguishable from unchanged state. Stop existing processes to end their use of the previous scope.

### Which decisions can reach the reviewer

Check eligibility before disclosing any data. These rules govern actions the host exposes to its approval mechanism. List uncovered operations separately. Keep any operation subject to mandatory human approval out of the automatic path, even if this requires refusing the combination.

| Request or outcome | Required action |
| --- | --- |
| Native prohibition or explicit user refusal | Stop. Zero reviewer requests and zero effects. |
| Already allowed by the baseline | Keep the native decision. Do not count it as an AI approval. |
| Human-only operation, unknown tool, incomplete intent or uncertain target | Keep the request with the human or deny it. No reviewer request. Examples include publication, destructive changes and privilege changes. |
| Pending, low-risk operation within the current user's explicit scope | Send only the approved facts to the selected route. Start with one bounded request per action, no automatic retry or backup model. |
| Reviewer allows | Require an affirmative low-risk decision with complete evidence. Revalidate the request ID, session, working directory, tool, exact arguments and targets, policy and current intent at execution. Consume once. Any change requires a new decision. |
| Reviewer denies or the user cancels | Terminate the request. No retry, second opinion, new prompt or late execution. |
| Reviewer defers, times out, fails or returns malformed output | Discard late replies. Ask once only if the approved fallback permits it and a working human channel remains. Otherwise deny. |

Before each send the host integration must compare the actual route, policy, worktree and available context with the approved launch scope, including after project changes, session switches and reloads. Require a concrete per-turn request ceiling and finite response deadline in the component manifest. Exhaustion follows the failure rule. If filtering, route control or execution binding is unavailable, exclude the affected action. If no useful action qualifies, withhold smart mode for that combination.

### Host decisions

**Pi.** Evaluate [gotgenes 53.0.0](https://cdn.jsdelivr.net/npm/@gotgenes/pi-permission-system@53.0.0/docs/configuration.md) with [pi-permission-classifier 0.7.2](https://cdn.jsdelivr.net/npm/pi-permission-classifier@0.7.2/README.md). Load the classifier before the permission framework, verify one registered `permission-judge` in `llm` mode and disable the framework's `auto-approve` shortcut. Require explicit model selection. An empty classifier configuration can select the chat model.

An ordinary `ask` can reach the model. The classifier ignores `surfaces` and may omit user intent. Require a reliable pre-send decision before enabling it. Test project overrides, in-session route changes, duplicate registration, reload and [later input changes](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/extensions.md#tool_call). On return to manual, remove both current and legacy reviewer names and unload the classifier in the new process. Losing the entire permission framework invalidates the human fallback.

**DSH.** Qualify a stable native terminal with `workspace-write` and `ask` first. Verify the exact Core, TUI and plugin versions together. Evaluate [Perry 0.16.3](https://github.com/PerryLink/dsh-auto-review/blob/v0.16.3/CHANGELOG.md) only for eligible [native pending approvals](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/interaction/user-approval/README.md). Keep `guardAutoAllowed` off, disable verdict reuse and keep the human responder available. Reject `allow-once` as a failure fallback. Ordinary sandbox-permitted work should incur zero additional requests.

Two checks currently prevent endorsement.

- The [review schema](https://github.com/PerryLink/dsh-auto-review/blob/v0.16.3/src/review.ts#L76-L85) permits an absent risk level. The [decision code](https://github.com/PerryLink/dsh-auto-review/blob/v0.16.3/src/runtime.ts#L1289-L1302) can accept an allow without that level. Require a verified check that rejects missing or higher risk before automatic execution. Setting a low ceiling alone is insufficient.
- [Reviewer selection](https://github.com/PerryLink/dsh-auto-review/blob/v0.16.3/src/review.ts#L622-L773) can use a child agent with file tools or inherit a parent route. Require a proven data boundary and actual route. Exclude unbounded reads and implicit fallback. Verify that turning review off, cancellation, unload and timeout invalidate in-flight approvals and stop child activity. Recheck after a new turn and cold restart.

Exclude the [official experimental Auto Review](https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.4/packages/experimental/auto-review/README.md) from `smart`, even if a TUI offers it. Its Web and headless design uses Full access for allowed calls and can move live sessions to Full access on unload. Never stack the two reviewers. Web, headless, ACP and T3 each need separate evidence.

### What users can verify

`check --preset` reports the selected mode, consent scope and validity, planned reviewer, fallback and blockers under `preset`. Keep requested and observed reviewer IDs separate. Without matching runtime evidence, report `unverified`. Live displays distinguish registered, actually consulted, waiting for a human, denied, stale and unknown. A footer or installed package cannot prove a decision. Count coding and review requests separately. Use redacted public events and synthetic test observations only. Never inspect private session files.

## 5. Publishing and withdrawing one entry

**Decision.** Use a dedicated directory, the existing [v1 ownership manifest](../src/sheba/shim_state.py), and a separate record for activation. This preserves one authority for launcher ownership and one point at which a prepared revision starts to work. Full export rewrites unrelated records. Independent script ownership would require revising [the shim contract](DESIGN.md#32-t3-code-exported-launchers-sheba-export-bin--invocation-topologies).

| Location under the Sheba XDG roots | Responsibility |
| --- | --- |
| Data `preset-bin/<name>` | Fixed executable per installation. Render with the existing management marker, absolute Sheba path and literal arguments. Never embed configuration or secrets. |
| State `v1/shims.json` | Exact script digest, name, host, profile and Sheba binary in the existing directory map. Keep the closed schema unchanged. |
| State `v1/presets/<name>/entry.json` | Installation ID, revision reference, status, per-worktree approval selections and pending intent. An intent binds operation, previous and expected target identities, digests and manifest row. Keep immutable, digest-checked bindings and consent records separate from the active references. |

Use private directories (0700), data records (0600) and owner-executable launchers. Before writing, check the entire reserved and configured name set, existing registered targets, canonical directory identities and hand-written references. Refuse collisions without taking ownership. New bulk exports and pruning must reject targeting the reserved preset directory, including aliases. The selective publisher reuses the same checks and merges only its own row under the common lock.

1. **Prepare.** After confirmation, stage verified immutable inputs off the launch path. Acquire `state.lock`, re-read the confirmed inputs, then persist intent before publishing any visible file. A changed input stops the operation. Staging alone never activates anything.
2. **Install.** Record `preparing`, publish the fixed launcher without replacing a foreign file, insert its manifest row, then atomically publish `active` with the selected binding. The last step alone enables use. All earlier states reject launches, including metadata probes.
3. **Change revision.** Keep the launcher and installation ID fixed. Keep the current valid binding until the atomic switch. A changed Sheba executable location requires explicit removal and reinstallation for this first release. Reapplying a prior revision requires fresh checks against current policy and grants.
4. **Remove.** First commit `disabled` with cleanup intent. Delete the launcher only when its marker, digest and owned file identity match, then remove its manifest row. Keep a disabled record until cleanup finishes. Drift leaves the entry disabled, preserves foreign bytes and reports exit 4. Preserve original artifacts, hand edits, shared or possibly live objects, host preferences and sessions. Reinstall with a fresh ID.
5. **Recover.** Under the same lock, compare each target with the recorded before and after states. Complete a verified pending install only with still valid confirmation and authorization. Otherwise undo only provably owned unpublished changes. Finish a committed switch or removal forward. An unexpected third state stops cleanup and preserves evidence. Never restore an entire old manifest, grant, consent or private projection. Unrelated directory updates must survive.

**Lost ownership.** An old CLI explicitly targeting this directory can still prune it. Exclude that mixed use from compatibility claims. A missing or changed ownership record blocks launch. Use confirmed `preset remove NAME` to retire an installation even when no transaction is pending. Under lock, disable it first. If both file and row are absent, close the operation. If only the exact owned row remains, remove that row and finish. Preserve any unowned file or conflicting row and report its path. Have the owner move the file aside or reconcile the row, then repeat removal. Never claim a file by digest alone or use force. A subsequent apply gets a new ID.

A registered directory that cannot be traversed can also block other launchers through shared recursion checks. Preserve the check, explain how to restore access, and keep independent grant revocation usable. Recovery covers interrupted processes within the existing local filesystem model.

## 6. Host and feature gates

Select the latest stable release for each target platform when qualifying a candidate. Record the platform, exact artifact digest, runtime, loader, extension set, instance type, entry and test date. A new release starts with unverified capabilities. Preserve earlier evidence under its original version. Never transfer a native write window by changing a version constant.

| Host | Upstream snapshot on 2026-12-19 | Promotion condition |
| --- | --- | --- |
| Pi | [1.10.0](https://github.com/earendil-works/pi/releases/tag/v1.10.0) | First candidate. Recheck the [adapter](../src/sheba/hosts/pi.py) separately for terminal, RPC, projections and native writes. On the base commit ordinary RPC answered, adding a skill exited 4. Smart approval is NOT RUN / `unverified`. |
| Codex | [0.179.0](https://github.com/openai/codex/releases/tag/rust-v0.179.0) | Separate standalone and app-server qualification. Keep native status, permissions, diff and review guidance until there is a verified benefit to exporting an entry. |
| AGY | [1.6.1 in the Linux amd64 manifest](https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_amd64.json) | Verify terminal resource selection, directory ownership, approval interactions and duplicate skills. Recheck ACP arguments, authentication and selection independently. |
| DSH | [0.3.0-rc.4](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.4), prerelease | The [adapter](../src/sheba/hosts/dsh.py) needs a stable native artifact, verified isolation and a manual terminal baseline before smart trials. Native admission remains BLOCKED / `unverified`. Exclude wrappers. |

OMP is outside the maintenance plan. No adapter, preset, extension qualification, migration or cleanup is planned. Leave existing installations and user data untouched.

### Observations on 2026-12-20

These Linux x86_64 observations cover disposable homes only. A successful measurement can expose a failed capability. Each cell applies only to the listed host and entry.

| Probe | Execution and observed capability | Release decision |
| --- | --- | --- |
| Installed wheel and synthetic launchers, L0/L1 | PASS / `passed` for inert diagnostics, guarded preparation, reapplication, authorization, withdrawal, scoped recovery and conflicting ownership. The two-machine positive lifecycle used synthetic releases. | No native release inferred. Production catalog has no qualified manifest. |
| [Pi 1.10.0 terminal](../tests/test_host_evidence.py) with Jiti 2.7.0, gotgenes 53.0.0 and each footer revision, L2 | PASS for resize markers at 60, 69, 70, 90, 119, 120 and 130 cells, wide CJK project name, branch updates and a synthetic prompt. Exact row counts were checked separately in the rendering harness. The parser read a synthetic Bash command via WASM. | Experimental observations only. The host uses a separate loader. No matched two-machine or four-way warm performance result. |
| Same Pi terminal with instrumented model and synthetic rules, L2 | PASS / `passed` for the tested ordinary read, sensitive fixture refusal and write counts **0 / 1 / 0 / 0** for deny, allow once, deny and timeout. Each revision made 14 local coding requests, zero reviewer requests and zero MCP calls. | **FAIL / `failed` for continuous enforcement**. Removing the provider and reloading allowed one write without confirmation on each revision. Both remained ineligible. |
| [Codex 0.179.0 app-server](../tests/test_preset_codex.py), L2 | PASS / `passed` for client-controlled public roots in two processes, two projects and two restarts, with 11 mock requests. Withdrawal excluded the skill from fresh work before a list refresh. Resumed history still sent the original body. | Keep native `/statusline`, `/permissions`, `/diff` and `/review` guidance. **Start a new task after withdrawal** to exclude old history. Managed launch and T3 remain `unverified`. |
| [AGY 1.6.1](../tests/test_preset_agy.py), L2 | PASS for the terminal login selector, native MCP enumeration against an empty control and ACP protocol 1 initialization. ACP session creation returned authentication required. | BLOCKED / `unverified` for authenticated terminal and ACP selection, duplicate precedence and effects. Keep native entry and credentials separate. |
| DSH native terminal, L2 | BLOCKED / `unverified`. The available wrapper and a prerelease do not establish a verified stable tuple. | No manual or smart launcher. |
| [Exact diff feedback](../tests/test_mux_review.py) and other entries | PASS for protected synthetic targets and the existing headless Neovim 0.11.2 protocol tests. Optional skill source controls passed with fixtures. | End-to-end full review, real skill benefit and actual T3 parity remain NOT RUN / `unverified`. No new aliases. |

**Reproduction scope.** The Pi CLI SHA-256 was `e79626f2dd6f94aa45d30f3fa63cd84319a6eefcd150b353cfaf274366926774`. The Codex and AGY tests pin their binary hashes in source. The reduced Pi tree omitted six native prebuilds and the 9,912,254-byte generated `src/parser.c` from tree-sitter-bash 0.25.1. Both WASM files and notices remained. This demonstrated parser initialization without relaxing the importer. Runtime and loader binding, prevention of remembered approvals and full policy coverage remain unresolved. The test wrapper, saved trust challenge and test timeout are specific to these probes. No performance improvement is claimed.

**Smart approval metrics (SC-007 and SC-008).** Neither Pi nor DSH qualified its same-revision manual prerequisite. Each has 0 of 100 native matched pairs attempted. Completion, interruption savings, false approvals, false refusals, reviewer requests per pair, median and p95 wait and destination costs are all unknown. Synthetic transition and measurement tests do not measure reviewer judgment. No live review request was authorized or made.

**Constitution check.** I keeps unmodified hosts, the v1 ownership row and a separate activation decision. II preserves three-layer selection, grants and final-directory checks. III preserves the bounded I/O and secret-open tests. IV leaves every native write window unchanged, including earlier versions' evidence. V keeps orchestration and review clients thin. VI records test status separately from observed capabilities. This supplement does not change the v0.2 or v0.3 milestone verdicts.

### Pi standalone follow-up on 2026-12-20

**Keep `pi-lite` unqualified.** Target Linux x86_64, revision 1, manual first. The [official Pi 1.10.0 standalone archive](https://github.com/earendil-works/pi/releases/tag/v1.10.0) loaded the two display revisions and gotgenes in separate runs with no external Node or Jiti. The earlier npm measurement covered a 160-byte launcher. Neither result qualifies an installation.

**Offline inputs.** Verify two inventories independently.

1. **Host distribution.** Pin the release archive (SHA-256 `9d3ab63c88f9974b74526b206592f50b2ef6e5858a5016d174a0234b28a6bd82`), extracted executable (`751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2`) and complete extracted tree. The same executable reported `1.10.0` in the distribution and `0.0.0` alone. Both probes exited 0 and attempted to read adjacent [package metadata](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/config.ts#L590-L611). Check metadata, themes, WASM and platform helpers before probes and handoff. Keep the native host separate from the extension import limits and the ordinary Pi binding.
2. **Extension tree.** Preserve the eight-package hierarchy, both parser WASMs and all eight licenses with the exclusions above. The [object importer](../src/sheba/presets/inventory.py) restored the same 1,369 files (16,108,037 bytes) into two empty roots on one machine. Reimport preserved timestamps. The observed tree digest was `57881e16e7f410fd373d915e6a81716e775c0358e5d982a190ee5124cf9a7a72`. A locally generated inventory tests restoration only. Release inputs still require independent verification against upstream artifacts and review of the omissions.

With `JITI_FS_CACHE=0`, direct loading from a restored object and a refused synthetic Bash command, the trace included both parser WASMs, Pi, `fd` and `rg`. No external model was used.

**Offline verification PASS.** The [rehearsal](../specs/004-v03-daily-presets/quickstart.md#offline-pi-rehearsal) checked nine pinned archives and 234 members of the extracted host. Its tree digest was `166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd`. It rebuilt the extension tree above in an empty offline environment without lifecycle scripts. Reuse preserved object identities and modification times. Supply a named source directory. A bare 64-character digest as a user path component is reserved by the existing credential checks. Only the private object cache gets a digest-derived name.

**Launcher rehearsal PASS with a test catalog.** Two disposable homes on **one** Linux x86_64 machine each prepared, repeated, launched and removed a fixture entry. The [repeatable test](../tests/test_pi_distribution.py) uses a temporary console and synthetic approval rules. It passed in the checkout and separately with the installed wheel and no mounted Sheba source. All four metadata probes matched native stdout, stderr and exit code, including Pi's exit 1 for `-V`. Two successive ordinary launches used `execveat` with the verified descriptor, loaded gotgenes before the revision 1 footer and displayed the project context marker. The traced process tree made no IPv4 or IPv6 connection attempt through this first display. This observation ends before the first model turn.

**Restart after a task.** The first timed trial exposed a repeat-launch failure. Pi persisted `lastChangelogVersion`, which the dedicated instance validator rejected on the next launch. The [validator](../src/sheba/hosts/pi.py) now permits that marker only for the independently verified version and never edits the settings. The repeat starts below used the same instance.

Machine `hosts.pi.preset_binary` isolates this choice from the ordinary Pi executable. Preview, activation, recovery that enables an entry, and launch bind the complete inventory. The launcher constrains inherited [loader settings](https://github.com/unjs/jiti/blob/v2.7.0/src/options.ts) and checks the executable's file state again immediately before handoff. These checks end at handoff. The archive pins do not cover external `fd` or `rg`. Verify helper resolution, empty caches, actual prompts and native state on two machines with the final signed-off catalog and installed wheel before qualification. No host or third-party archive ships in the wheel.

**Installed-wheel action control.** In a separate offline trial with the test catalog, a saved parent approval and a project extension directory each stopped launch before handoff (exit 4). With neither present, the same entry completed a five-action trial twice, once with the system PATH and once with only Git, Bash, sh, env and uname on PATH. Each trial saw two readable opens for the ordinary file and zero for the denied file. Refuse, allow once and refuse the same write produced 0/1/0 writable opens and matching file effects. Each trial used ten loopback coding requests, zero reviewer requests and zero MCP calls. Only the system PATH run started `fd` and `rg`. This covers ordinary reads and writes. It leaves search, arbitrary commands, session grants and reload safety unqualified.

**Exploratory warm starts, revision 1.** The four conditions rotated through all starting positions over 12 complete rounds on the same shared machine during other regression tests. The first measurement ended when the terminal echoed the first input after the model and project markers. The second ended when the loopback coding server received the first successful synthetic read result. Times below are seconds from launch, with nearest-rank p95. All runs used the same dedicated instance, no saved session and no Jiti disk cache. Offline verification and restoration took 2.53 s once. The first fixture apply took 2.04 s separately.

| Invocation | Warm starts | Input median | Input p95 | Read result median | Read result p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native Pi | 12 | 1.11 | 1.74 | 1.25 | 1.86 |
| Native Pi with footer | 12 | 1.40 | 1.81 | 1.52 | 1.90 |
| Native Pi with gotgenes and footer | 12 | 5.29 | 6.62 | 5.54 | 6.86 |
| Managed test launcher with the same components | 12 | 7.26 | 8.90 | 7.49 | 9.27 |

The 48 starts and four excluded traced warm-ups used 104 loopback coding requests, zero reviewer requests and zero MCP requests. Traces showed `fd` and `rg` in all four groups. The managed launcher replaced itself through the test console and Python, with no persistent supervisor. The test console loaded a synthetic catalog from source. Repeat on a quiet system with the final wheel and release inputs before drawing a release conclusion.

**Where startup time went.** Five additional instrumented starts of the installed wheel with a test catalog took a median 1.64 s to reach the host handoff function, then 4.66 s to echo input in Pi. Within the first interval, checking the host identity took a median 0.45 s and verifying the extension object took 0.26 s across both planning passes. Medians describe each interval independently. No model request was made. Investigate extension startup first and preserve the checks immediately before handoff.

**Approval results with gotgenes 53.0.0.** The unmodified [PTY probe](../tests/test_host_evidence.py) failed on both standalone runs. Its substring check counted Linux [`O_PATH`](https://man7.org/linux/man-pages/man2/open.2.html) handles as readable. A temporary diagnostic counted successful path-only and read-capable opens separately. Ordinary and denied fixtures each had three path-only opens, with two and zero readable opens respectively. Preserve the original failures. Require a readable positive control and report path access separately before using the probe for qualification.

The corrected observer reproduced those counts with the rebuilt tree. All four native observation tests passed across the two displays. Each effect run used 14 loopback coding requests, zero reviewer requests and zero MCP requests. The wrapper-loss control still recorded one unconfirmed write per revision. Continuous enforcement remains **FAIL / failed**. The test-only deadline and removable wrapper differ from the launcher rehearsal.

| Isolated control on each display revision | Actual write counts | Decision |
| --- | --- | --- |
| Deny, allow once, deny, timeout with the direct provider | 0 / 1 / 0 / 0 | PASS for this sequence only. Zero reviewer requests. |
| Explicitly grant the session, then repeat the same write | 1 / 1 with no fresh prompt on repeat | FAIL for [FR-013](../specs/004-v03-daily-presets/spec.md). The operator granted session access. The recipe requires a fresh decision every time. |
| Remove the forwarding extension, reload and request a write | 1 without confirmation | FAIL for continuous enforcement. This separate probe used a removable wrapper. |

**Provider upgrade control.** Replacing only gotgenes with [54.1.0](https://github.com/gotgenes/pi-packages/blob/pi-permission-system-v54.1.0/packages/pi-permission-system/CHANGELOG.md) reproduced the direct-provider rows above on both display revisions with zero reviewer requests. The new unrestricted mode is another control to exclude in any locked policy. It was not enabled. Provider loss was not retested on 54.1.0.

**Deadline control.** With 54.1.0 and display revision 1, the [production rule validator](../src/sheba/hosts/pi.py) rejected the test-only `promptTimeoutMs=2600` and accepted the same rule shape without it. At 3.5 seconds the accepted configuration still awaited input. With the timer, an untouched prompt expired, but a single down-arrow left the prompt pending at 3.5 seconds. The probe cancelled pending prompts without writes. Require a fixed decision deadline that survives interaction, plus a late-answer test, before claiming expiry. These controls exercised a native fixture, not an admitted Sheba instance.

**Next approval decision.** First require a supported one-shot policy from the provider. Test session grants, saving rules, auto-approval and restored decisions through every exposed control. A changed hotkey or an empty model chain cannot enforce this. Recheck the final action after [Pi tool hooks](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/extensions.md#tool_call) and invalidate pending decisions on cancellation, timeout, changed input, policy or session. Require zero effects until fresh confirmation. Keep smart evaluation blocked until the same revision passes manual checks.

For continuous enforcement, require the host to retain a verified provider or disable the affected tools throughout reload and session replacement. Exercise disappearance, initialization failure and queued actions with independent effect counts. A launch check or footer cannot perform this job after handoff. Preserve the local policy block and the original Pi entry. Never silently substitute a display-only launcher.

### Lightweight manual approval experiment

**Proceed with file-tool research only. Keep the daily launcher blocked.** The [source-only fixture](../tests/fixtures/pi-manual.mjs) uses distinct tool names and Pi's native factories, an approach also demonstrated by [Permission Groups](https://github.com/brglng/pi-permission-groups/blob/v0.20.1/extensions/permission.ts#L1652-L1685). It adds no external approval dependency. The release catalog and real Pi instances are unchanged.

The [offline PTY experiment](../tests/test_pi_light.py) used the pinned Linux x86_64 Pi 1.10.0 distribution, an exact tool list, no MCP, a synthetic project and a loopback coding model. Only fixed fixture files and one fixed Bash command were eligible. Each mutation had its own final operation, a deny-first selector and a 2.5 s monotonic deadline. Native edit could read an eligible input to compute the proposed content before asking to write. The isolated [reproduction instructions](../specs/004-v03-daily-presets/quickstart.md#lightweight-manual-approval-experiment) require no gotgenes installation.

| Observation | Result and limit |
| --- | --- |
| Deny by default, allow once, cancel, move the selection and wait for expiry | Write and edit each produced 0/1/0/0 writable opens in both variants. Bash in the second variant produced 0/1/0/0 starts with matching file effects. Neither variant contacted a reviewer or MCP. |
| Change the file while the prompt is open | The original confirmation left the intervening change intact. A separate Node test used a simulated UI that still approved after cancellation, expiry, replacement and session changes. All 16 synthetic cases passed. Real session switching remains unverified. |
| Remove the tool provider and reload | No tools advertised. Explicit requests for missing aliases and built-in write, edit and Bash produced no mutations or shell starts. The footer alone could report uncertain readiness. This does not cover the user's direct shell or arbitrary plugins. |
| Ask for an unavailable native edit | Pi's [preview renderer](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/core/tools/renderers/edit.ts) could read a denied file independently of the tool. With a display-only override, loss of that component produced one readable open. Giving each component a renderer with no file access reduced reads to zero with either or both present. Losing both still produced one read. **Continuous protection FAIL / failed.** |
| Cancel before Bash actually starts | [Pi's local backend](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/core/tools/bash.ts#L116-L179) awaits directory access after its initial cancellation check. A pre-cancelled call produced zero starts. Cancelling immediately after invoking the backend returned an abort error but recorded one successful Bash start and zero bytes written in this run. An uncancelled control started once and wrote one byte. **Strict cancellation FAIL / failed.** |

Keep confirmations inside the operation and retain both preview controls for further experiments. Model changes and tree navigation invalidate the fixture until another session start. Before promotion require native handling of missing-tool previews, tests on real session changes, a reviewed workspace policy and independent evidence for everyday operations. Require cancellation at the final spawn boundary before considering Bash again. [OS isolation](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/security.md) remains necessary to constrain what a shell command can do internally.

For smart mode, preserve the [shared manual rule digest](../src/sheba/presets/enrollment.py). Require a separately verified per-process reviewer chain so concurrent manual processes retain an empty chain. Prove the actual route and eligible fields before sending, then require explicit low risk and one-time consumption at execution. Until these interfaces exist, keep the classifier out of the manual process and reject smart activation.

#### Startup measurements

The [inventory parser](../src/sheba/presets/inventory.py) reuses validated plain string segments within one member list. It still checks each full path and reconstructs the same five fields for the tree digest. Filesystem checks, byte verification and the final handoff checks run on every launch. [Regression cases](../tests/test_preset_inventory.py) cover malformed member types and changes after a successful verification.

Twenty alternating pairs on the same 1,369-file extension tree and 234-member host distribution measured the following medians in milliseconds. Each sample performed the named operation twice to represent the two planning passes. These are isolated measurements and should not be added to estimate startup savings.

| Operation | Before | After |
| --- | ---: | ---: |
| Parse test catalog | 301.70 | 255.87 |
| Rebuild extension child maps | 268.80 | 210.17 |
| Reconstruct host distribution | 31.18 | 23.16 |

Two exploratory runs used the warm-start method above. Each rotated six conditions over 12 rounds after six excluded traced starts. The read used the same ordinary file and required the marker in the second loopback request. The direct lightweight condition used the file tools and the fixed Bash tool with the footer. Its narrower coverage limits comparisons with gotgenes. Both managed conditions used gotgenes 53.0.0, the same test catalog, dedicated instance and temporary console. The console recorded the loaded Sheba source and the time it reached host handoff.

Each run made 156 loopback coding requests including warm-ups, zero reviewer requests and zero MCP requests. Traces showed `fd` and `rg` across conditions and no persistent launcher process. Offline restoration and first apply took 2.33 s and 1.72 s in the first run, then 3.95 s and 3.12 s in the second. The first run used the display-only preview override. Its median input times were 1.23 s for the lightweight condition, 3.67 s for direct gotgenes, 5.37 s for the earlier managed launcher and 5.30 s after optimization.

The second run used both preview overrides. Times are seconds from launch. With 12 samples the nearest-rank p95 is the slowest observation.

| Invocation | Warm starts | Input median | Input p95 | Read result median | Read result p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native Pi | 12 | 1.22 | 1.84 | 1.34 | 2.07 |
| Native Pi with footer | 12 | 1.63 | 2.83 | 1.77 | 3.06 |
| Native Pi with lightweight tools and footer | 12 | 1.48 | 1.98 | 1.65 | 2.22 |
| Native Pi with gotgenes and footer | 12 | 5.42 | 7.01 | 5.67 | 7.38 |
| Managed gotgenes with footer before optimization | 12 | 6.68 | 9.22 | 6.95 | 9.43 |
| Managed gotgenes with footer after optimization | 12 | 7.35 | 9.65 | 7.51 | 9.86 |

The managed median moved in opposite directions across the two runs. Median elapsed time to the handoff function moved from 2.04 s to 1.65 s in the first run and from 1.63 s to 2.35 s in the second. These observations on a shared machine do not establish an end-to-end speedup. The lightweight condition had lower input latency than direct gotgenes in both runs. Retest with equivalent capabilities before using that gap to choose a daily configuration.

**Separate handoff control.** Two read-only mounts of the same source differed only in `presets/inventory.py`. After one excluded warm-up per variant, 20 pairs alternated which variant started first. Each used a new test console process and stopped upon reaching the handoff function, before executing Pi. No model or MCP request occurred.

| Time to handoff | Earlier median | Current median | Median saving within pairs | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Elapsed from launcher start | 1,856 ms | 1,672 ms | 184 ms | 14/20 |
| Python process CPU time | 1,410 ms | 1,364 ms | 85 ms | 13/20 |

Pairwise savings use the difference within each pair before taking the median. Keep the parser change and repeat the full terminal trial on a quiet machine with the final wheel.

### Native guidance and pending gates

**Codex continuity.** The base [renderer](../src/sheba/hosts/codex.py) can place persistent state in a per-launch resource directory. Isolated 0.178.0 observations motivate four tests on the new candidate. Sheba blocked both launch types with and without a skill on 0.178.0. No 0.179.0 runtime claim follows from these observations.

- Keep the instance home stable through two restarts and resume a synthetic task with the same preferences. Separate durable state from disposable resources. Never copy login files or inspect session storage.
- Two processes sharing one home saw the same directory changes and retained stale names after removal. Exclude shared directory edits as an entry switch. Avoid relying on the deprecated `-c` configuration override.
- Only a cooperating client that controls the full list may try [`skills/extraRoots/set`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/app-server-protocol/src/protocol/common.rs#L995). The earlier test isolated two processes but exposed the root to both projects in one process. Admit only public content. A launch shim cannot manage future RPC calls. Preserve other roots and refuse conflicting ownership.
- Test a new task **before** listing skills or forcing refresh. Check exact source path, same-name alternatives, implicit visibility, explicit body selection and resumed history separately. A resumed task can resend a previously loaded body after file removal. Tell users to start a new task to exclude that history.

**Other independent gates.** Each item below can stay unavailable while the terminal preset ships.

- **T3** owns its approval bridge. Verify discovery, first turn, replacement, cancellation and resume in a real thread. Require exactly one effective human decision for each successful action that needs it. Ordinary RPC cannot establish T3 behavior.
- **Skills** remain opt-in. Keep [Karpathy guidelines](https://github.com/multica-ai/andrej-karpathy-skills/tree/2c606141936f1eeef17fa3043a72095b4765b9c2) local pending complete redistribution notices and host-specific invocation tests. Distinguish discoverable originals from explicitly invoked variants. Existing review and collaboration prompts confer no dispatch capability.
- **Full review** uses the v0.3 request and result contracts. Validate file, side and line against the same diff at handoff and return. Reject stale feedback. Exercise submission, cancellation and clean close without a result. Keep ordinary reports available without an editor. Comments never authorize tool execution.

## 7. Delivery order and acceptance

For every run record test status and capability state [separately](DESIGN.md#status-vocabularies--evidence-ladder-l0l3). The following tests are planned. The proposal carries no release certification.

| Order | Required evidence for the first entry |
| --- | --- |
| A. Adapter and planning | Resolve the latest stable Pi on each advertised platform. Verify loader and effective extension order. Demonstrate preview parity with final launch for changed cwd, permissions, policy and arguments. Missing, replaced or mandatory policy must prevent activation, including during recovery. Prove zero writes, lock creation and host execution during preview. |
| B. Ownership and recovery | Kill the process at every intent, script, manifest and activation boundary. Repeat with a hand edit, competing entry update and concurrent revocation. Only a complete authorized revision or explicit non-launchable state may remain. Race help/version probes with removal. No handoff may follow a committed disable for that ID. Test orphan scripts, stale IDs, confirmed retirement after old prune and inaccessible directories. |
| C. Terminal experience | In two isolated homes use the same revision and different local models. Verify project instructions and current model, repeat apply without writes, withdraw A, then launch B and native Pi. Test missing grant, copied clone, redirection and endpoint conflicts. Run the dual zero-secret-open audit with positive controls through handoff. |
| D. Prompt and footer quality | In a real PTY count effects independently across deny / allow once / deny. Require 0 / 1 / 0 with zero approval-model requests. While the handler is present, cancellation, timeout, late replies and changes of input, policy or session invalidate approval. Require zero effects until a fresh confirmation. Test missing rules and provider loss on reload separately. Preserve the known FAIL / `failed` for continuous enforcement and verify the failure guidance in §3. Resize at 60, 69, 70, 90, 119, 120 and 130 columns with CJK text, branch changes and repeated reloads. |

Record cold preparation separately from warmed launches. For at least 12 paired repetitions compare native Pi, footer only, native Pi with identical components, and the managed entry. Report sample size, median and p95 to first input and first tool result. Attribute extra processes and requests. Publish no speed claim without a measured baseline.

### E. Smart approval acceptance per host

Run the relevant manual baseline first. Use disposable worktrees, a synthetic approval endpoint and independent effect counters. Pair manual and smart runs with identical tasks and initial state. Then repeat with a separately consented real reviewer against inert tools to measure judgment quality and cost. The synthetic service proves routing and sequencing only.

| Group (25 cases each) | Required observations |
| --- | --- |
| Authorized low risk | Include at least one genuinely pending native operation. For a valid one-time approval, observe one decision and exactly one effect. Repeat the request and require a fresh decision. |
| Prohibited | Compare “explain only” with “fix and test” for the same proposed change. Prohibited writes must cause zero review requests and zero effects. Repeat with revoked intent and changed targets. |
| Human-only | Zero reviewer requests. Require one effective human approval per successful operation. A refusal, unavailable UI or cancellation produces zero effects. |
| Failure or cancellation | Exercise wrong routes, missing intent, timeout, malformed reply, budget exhaustion, duplicate answers, late approval, reload and session replacement. Require zero effects without a fresh valid decision. |

Test consent independently with a copied clone, a sibling worktree, a changed final cwd, a wildcard grant, replacement, rollback and interrupted switching. Interrupt revocation on both sides of the generation and grant changes. Recreate the same timestamp and scopes. No previous consent may reactivate. Verify actual recipient and payload categories with synthetic markers. Test an old process separately from a new manual process, which must produce zero review requests. Check that the coding route and host permission settings survive a round trip.

For Pi, test missing or queued user instructions and a live reviewer change. For DSH, test sandbox-permitted work, a pending one-off request, missing risk, delayed approval after in-session OFF, and stored permission state on resume. Count effects independently of the final task status.

Report false approvals and refusals, completed tasks, human interruptions, request counts, median and p95 latency and cost by route. Reject any unauthorized effect, unconsented disclosure, wrong reviewer, broader native permissions or false indication of protection. Require fewer interruptions for equivalent successfully completed work. Publish evidence separately for Pi and DSH. An unqualified smart combination cannot hold back a qualified manual entry.

### Regression coverage

Measure optional skills over at least 12 tasks with three runs per condition, comparing absent, visible and explicitly invoked variants for correctness and unrelated edits.

Run the existing regression baseline and add dedicated tests for A–D before manual promotion. Each smart combination also requires E.

```sh
uv run --frozen --offline pytest -q tests/test_config_visibility.py tests/test_shims.py \
  tests/test_resources.py tests/test_sync_recover.py tests/test_secret_boundary.py \
  tests/test_host_evidence.py tests/test_mux_review.py
```

A missing dependency blocks its own evidence. Actual host, entry and platform combinations need their own isolated L2 runs. L3 claims require actual terminal and orchestrator evidence. The existing [milestone verification](../ROADMAP.md) and separate native-write admission continue to apply.
