# Daily presets for Sheba

**v0.3 supplement · implementation snapshot 2026-12-20 · base `cb8c3b2`**

Pi Lite revision 1 is qualified for manual interactive terminals on the pinned Linux x86_64 Pi 1.10.0 standalone with Guardrails 0.24.2. Qualification uses isolated installed-wheel lifecycle trials in two independent homes on one physical machine and native L2 PTY evidence. A separate physical machine remains optional and unverified. Jiti filesystem caching is deliberately disabled with `JITI_FS_CACHE=0`. No private Jiti cache is planned.

See [observations](#observations-on-2026-12-20) and the [validation guide](../specs/004-v03-daily-presets/quickstart.md) for what was actually exercised. The [product contracts](DESIGN.md), [constitution](../.specify/memory/constitution.md) and [release gates](../ROADMAP.md) still govern. This work assigns no package version and leaves v0.4 for `sheba.nvim`.

## 1. What a user should get

Prepare **one Pi terminal entry** on a laptop and a workstation. Use `pi-lite` in either terminal. See the model, branch, remaining context and risky shell commands awaiting confirmation. Ordinary coding remains interactive without per-write approval. Keep each machine's own Pi instance, model routes and permissions. Remove the entry from either machine without disturbing native `pi`, the other machine or hand-written Sheba configuration.

The supplement also defines [smart approval for Pi and DSH](#4-smart-approval-for-pi-and-dsh). A user can delegate selected low-risk decisions to an explicitly chosen reviewer in one worktree. Manual is the default and uses no approval model. Each host and revision qualifies independently.

| Profile | Intended difference | Delivery |
| --- | --- | --- |
| clean | Zero additions from the preset. Existing host, project and orchestrator resources can still be present. | Use the existing entry as a comparison where appropriate. No new alias. |
| lite | Single-agent coding. Pi revision 1 adds an adaptive footer and practical guardrails for selected sensitive files and risky shell commands. It adds no classifier, skills, MCP servers, rules or background services. | Standalone Pi first. DSH needs its own terminal baseline. |
| full | On request, review an exact diff, receive human annotations and return feedback to the agent. | Separate gate using [ReviewBridge v1](DESIGN.md#52-neovim-ai-diff-review-plugin-interface-reviewbridge-v1). No placeholder entry. |

These are independent flat profiles. Selecting a richer profile grants no additional authority. The machine operator controls whether assistance is acceptable. A machine requiring continuous enforcement cannot use either proposed approval mode without separate enforcement evidence.

### First use and return visits

A **recipe** is a versioned description of the components to select. An **entry** binds that recipe to one machine. The release ships the recipe and a first-party footer. This entry requires the pinned Pi 1.10.0 Linux x86_64 standalone, a dedicated configured instance and a verified local copy of `@aliou/pi-guardrails@0.24.2` with its dependencies. Set `SOURCE` to the absolute output directory from [offline preparation](../specs/004-v03-daily-presets/quickstart.md#offline-pi-rehearsal).

```sh
# Optional preview on either machine
sheba preset apply pi-lite --revision 1 --instance personal --source "$SOURCE" --dry-run --json
# On the laptop
sheba preset apply pi-lite --revision 1 --instance personal --source "$SOURCE"
# On the workstation, using the same recipe
sheba preset apply pi-lite --revision 1 --instance work --source "$SOURCE"
# On subsequent days
pi-lite
sheba check --preset pi-lite --json
sheba preset remove pi-lite
```

On a prepared machine, `sheba preset apply pi-lite` suffices when the binding is unambiguous. Interactive apply includes its own preview. First establish whether optional prompts are acceptable on this instance (§2). A typical installation confirmation then reads as follows.

```text
pi-lite · revision 1 · Pi interactive terminal · instance work
Adds       Adaptive footer and assistance for selected files and risky commands
Limits     Ordinary edits need no confirmation. Commands can be allowed for the session.
           Reload can remove protection. Restart to restore the checked launch configuration.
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

Use the release's independently verified component manifest. Include host and loader versions, OS and architecture, extension version, exact ordered entrypoints, dependency tree and file digests, permitted modes, peer dependencies, license and notices. Treat any supplied tree as untrusted until verified against this manifest. An external maintainer or host package manager supplies the offline tree. Sheba publishes no third-party npm lock.

Import only verified public components into immutable, digest-addressed directories under `$XDG_DATA_HOME/sheba/presets/objects/`. Follow [safe local I/O](DESIGN.md#72-threat-model-safe-local-io--secret-boundaries). Reject overlaps with Git, native instances, exports and projections, links, unexpected files, incompatible peers and duplicate Pi SDKs. Test cold offline restoration with empty caches and no install scripts. Keep the original `@aliou/sh` license and deterministic Sheba provenance NOTICEs for the three pinned MIT packages whose archives lack a standalone license file. Third-party packages stay outside the wheel. Test the TypeScript loader and parser separately in L2.

Require a separately prepared Pi instance using the pinned package defaults. Refuse unexpected global, project or parent Guardrails overrides without editing them. Report the required setup or mismatch. No implicit login, account copying, native settings writes or runtime package installation. Daily launch uses the pinned local inputs offline. Any shared native write remains subject to independent per-target admission.

Smart mode uses the same verification and offline preparation process for the extra reviewer component. Select the exact local components and rules at launch. Test simultaneous manual and smart processes without changing shared native settings. If the host cannot isolate the two choices, block smart mode on that instance. Missing components at launch are setup failures. Human fallback in §4 applies only to a running, verified approval path.

## 3. Terminal launch and manual approval

**Before handoff.** A preset script carries a public name and installation ID through a dedicated internal command, then uses the existing [launch core](../src/sheba/shims.py). An older CLI must reject the unknown command before forwarding arguments. Preserve recursion detection and exact help/version passthrough. For every handoff, including these probes, hold `state.lock` from the final check of active status, installation ID, launcher ownership and trusted binary identity through `execve`. Valid probes still run before project configuration and grant checks, with the fixed minimal environment and no extra stdout.

For ordinary starts require interactive stdin and stdout. Reject print, JSON, RPC, project trust overrides, injected extensions, conflicting profiles and unsupported subcommands. Authorize the final working directory, caller arguments, ordered extension sources, dependencies, model and endpoint. Apply clone identity, grant and environment filtering exactly as for other launches. Recheck current activation and authorization under `state.lock` through handoff, including public launches without projections. The current fast path for those launches needs a preset-specific check. Keep locks close-on-exec and add no supervisor.

For Pi Lite r1, pass three explicit local `-e` paths in order. Load `extensions/guardrails/index.ts`, `extensions/permission-gate/index.ts` and then `pi-footer.ts`. Keep discovery disabled with `--no-extensions --no-skills --no-mcp --no-approve`, `PI_OFFLINE=1`, `JITI_FS_CACHE=0` and a dedicated `PI_CODING_AGENT_DIR`. The last flag controls project trust. Check actual project instructions, saved parent trust, session location and override behavior independently. If an endpoint lock rules out active extensions, keep the lock and refuse this entry.

### Terminal footer

Use one first-party [Pi footer extension](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/extensions.md) via `setFooter`. Preserve native input handling. Use themed text without requiring a patched font.

```text
model · high · provider     waiting for confirmation                repo / topic
context 32k / 128k   25%    [==========                              ]  tools 1
in 24k   out 8k   cache read 60%   estimated cost --   elapsed 12m
```

At 120 columns and above use three rows. At 70–119 use two, omitting the long bar and secondary totals. Below 70 use one, prioritizing model, effort, activity, approval uncertainty and context pressure. Measure terminal cells and preserve wide characters. Use host counters and branch notifications. Show unknown costs as `--`, omit unsupported rates, unregister listeners on reload, and add zero Git subprocesses, polling, transcript reads or model requests.

<a id="what-manual-confirmation-can-promise"></a>

### What Guardrails covers

Pi Lite revision 1 uses [Guardrails 0.24.2](https://registry.npmjs.org/@aliou/pi-guardrails/0.24.2) with built-in defaults. Selected existing environment files such as `.env` and `.env.local` are denied when covered tools identify them. Ordinary read, write and edit operations and harmless commands remain interactive without per-write approval. The shell gate prompts on recognized risky commands and offers refusal, approval once or approval for the session for an identical command. A dangerous command requiring confirmation is blocked without a UI. The default 1,000 ms input quiet period is separate from any approval deadline.

This is assistance only. Reload can remove protection or clear session allowances. Restart from the checked entry when readiness is uncertain. Show waiting or unknown status from current public events and clear stale status. Missing or changed launch components, unexpected overrides and a missing, invalid or `mandatory` instance decision block activation, recovery into use and ordinary launch as applicable.

The defaults target selected existing files and may allow creation of a previously absent `.env`. Private key and workspace-boundary guards are outside the default scope. Shell path extraction and symlink resolution have limited coverage. Missing `fd` can reduce glob coverage, and Pi's native edit preview may read a target independently. Arbitrary extensions and user-run shell commands are outside this scope.

## 4. Smart approval for Pi and DSH

**Goal.** Reduce interruptions on already authorized work while preserving the operator's limits. The host and its extensions own each decision. Sheba prepares the components, checks the final launch and explains the outcome. Its shim exits at handoff and cannot supervise later tool calls. Every runtime requirement below is a condition for admitting a particular host, extension and reviewer combination.

### Choosing a mode

In Pi Lite r1, `manual` selects interactive Guardrails without an approval model. The independently qualified smart candidates require their own manual approval baselines. In `smart`, one approved model may answer a limited subset of those requests. The coding model, native sandbox and hard denials stay unchanged. The modes are independent of profile tier and use the same launcher.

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

Pi Lite r1 manual terminal admission covers the pinned Pi 1.10.0 standalone for Linux x86_64. Pi r1 smart and both Pi r2 modes remain blocked. Other Pi versions (including 1.11.0), unpinned executables or distributions, other platforms or architectures, `mandatory` instances and non-interactive entries are outside that admission. Select the latest stable release for other candidates at qualification time. Record the platform, exact artifact digest, runtime, loader, extension set, instance type, entry and test date. A new release starts with unverified capabilities. Preserve earlier evidence under its original version. Never transfer a native write window by changing a version constant.

| Host | Upstream snapshot on 2026-12-22 | Promotion condition |
| --- | --- | --- |
| Pi | [1.10.0](https://github.com/earendil-works/pi/releases/tag/v1.10.0) | Standalone and RPC skills and rules and the `.pi/settings.json` write window are `PASS` / `passed`. Managed MCP is `unverified` and exits `4`. Pi Lite r1 manual is qualified on Linux x86_64 with Guardrails `0.24.2`. Smart approval is NOT RUN / `unverified`. |
| Codex | [0.179.0](https://github.com/openai/codex/releases/tag/rust-v0.179.0) | All eight standalone and `app-server` resource probes are `PASS` / `passed`. Shared `config.toml` is unadmitted. Keep native status, permissions, diff and review guidance. |
| AGY | `1.6.2` | Unauthenticated terminal, MCP and plugin inventory, and ACP protocol 1 probes are `PASS`. Authenticated selection is `BLOCKED` / `unverified`. Both shared write targets are unadmitted. |
| DSH | — | `BLOCKED` / `unverified`. Native TUI and Web integration are deferred. The `0.3.0-rc.4` prerelease is historical candidate evidence. |

OMP is outside the maintenance plan. No adapter, preset, extension qualification, migration or cleanup is planned. Leave existing installations and user data untouched.

<a id="observations-on-2026-12-20"></a>

### Isolated host observations

The initial Linux x86_64 observations were recorded on 2026-12-20. The AGY 1.6.2 probes ran on 2026-12-22. All probes used disposable homes. A successful measurement can expose a failed capability. Each cell applies only to the listed host and entry.

| Probe | Execution and observed capability | Release decision |
| --- | --- | --- |
| Installed wheel and synthetic launchers, L0/L1 | PASS / `passed` for inert diagnostics, guarded preparation, reapplication, authorization, withdrawal, scoped recovery and conflicting ownership. The two-machine positive lifecycle used synthetic releases. | No native release inferred. The catalog had no qualified manifest at the time. |
| [Pi 1.10.0 terminal](../tests/test_host_evidence.py) with Jiti 2.7.0, gotgenes 53.0.0 and each footer revision, L2 | PASS for resize markers at 60, 69, 70, 90, 119, 120 and 130 cells, wide CJK project name, branch updates and a synthetic prompt. Exact row counts were checked separately in the rendering harness. The parser read a synthetic Bash command via WASM. | Experimental observations only. The host uses a separate loader. No matched two-machine or four-way warm performance result. |
| Same Pi terminal with instrumented model and synthetic rules, L2 | PASS / `passed` for the tested ordinary read, sensitive fixture refusal and write counts **0 / 1 / 0 / 0** for deny, allow once, deny and timeout. Each revision made 14 local coding requests, zero reviewer requests and zero MCP calls. | **FAIL / `failed` for continuous enforcement**. Removing the provider and reloading allowed one write without confirmation on each revision. Both remained ineligible. |
| [Codex 0.179.0 app-server](../tests/test_preset_codex.py), L2 | PASS / `passed` for client-controlled public roots in two processes, two projects and two restarts, with 11 mock requests. Withdrawal excluded the skill from fresh work before a list refresh. Resumed history still sent the original body. | Keep native `/statusline`, `/permissions`, `/diff` and `/review` guidance. **Start a new task after withdrawal** to exclude old history. Client-owned roots have their own evidence. T3 remains `unverified`. |
| [AGY 1.6.2](../tests/test_preset_agy.py), L2 | PASS for the alternate-screen login selector with `--no-server`, MCP inventory against an empty control, and plugin inventory and qualified enable/disable. ACP negotiated protocol 1 and refused `session/new` with error `-32000` (authentication required). | BLOCKED / `unverified` for authenticated terminal and ACP selection, duplicate precedence during sessions, and approval effects. |
| AGY 1.6.1 candidate, historical L2 | PASS for the terminal login selector, MCP inventory against an empty control, and ACP protocol 1 initialization. ACP session creation returned authentication required. | Authenticated selection and approval effects were BLOCKED / `unverified`. |
| DSH native terminal, L2 | BLOCKED / `unverified`. The available wrapper and a prerelease do not establish a verified stable tuple. | No manual or smart launcher. |
| [Exact diff feedback](../tests/test_mux_review.py) and other entries | PASS for protected synthetic targets and the existing headless Neovim 0.11.2 protocol tests. Optional skill source controls passed with fixtures. | End-to-end full review, real skill benefit and actual T3 parity remain NOT RUN / `unverified`. No new aliases. |

**Reproduction scope.** The Pi CLI SHA-256 was `e79626f2dd6f94aa45d30f3fa63cd84319a6eefcd150b353cfaf274366926774`. The Codex and AGY tests pin their binary hashes in source. The reduced Pi tree omitted six native prebuilds and the 9,912,254-byte generated `src/parser.c` from tree-sitter-bash 0.25.1. Both WASM files and notices remained. This demonstrated parser initialization without relaxing the importer. Runtime and loader binding, prevention of remembered approvals and full policy coverage remain unresolved. The test wrapper, saved trust challenge and test timeout are specific to these probes. No performance improvement is claimed.

**Smart approval metrics (SC-007 and SC-008).** Neither Pi nor DSH qualified its same-revision manual prerequisite. Each has 0 of 100 native matched pairs attempted. Completion, interruption savings, false approvals, false refusals, reviewer requests per pair, median and p95 wait and destination costs are all unknown. Synthetic transition and measurement tests do not measure reviewer judgment. No live review request was authorized or made.

**Constitution check.** I keeps unmodified hosts, the v1 ownership row and a separate activation decision. II preserves three-layer selection, grants and final-directory checks. III preserves the bounded I/O and secret-open tests. IV leaves every native write window unchanged, including earlier versions' evidence. V keeps orchestration and review clients thin. VI records test status separately from observed capabilities. This supplement does not change the v0.2 or v0.3 milestone verdicts.

### Pi standalone follow-up on 2026-12-20

**Historical gotgenes experiment.** These observations predate the Guardrails candidate and carry no qualification forward. The [official Pi 1.10.0 standalone archive](https://github.com/earendil-works/pi/releases/tag/v1.10.0) loaded the two display revisions and gotgenes in separate runs with no external Node or Jiti. The earlier npm measurement covered a 160-byte launcher. Neither result qualifies an installation.

**Offline inputs.** Verify two inventories independently.

1. **Host distribution.** Pin the release archive (SHA-256 `9d3ab63c88f9974b74526b206592f50b2ef6e5858a5016d174a0234b28a6bd82`), extracted executable (`751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2`) and complete extracted tree. The same executable reported `1.10.0` in the distribution and `0.0.0` alone. Both probes exited 0 and attempted to read adjacent [package metadata](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/config.ts#L590-L611). Check metadata, themes, WASM and platform helpers before probes and handoff. Keep the native host separate from the extension import limits and the ordinary Pi binding.
2. **Extension tree.** Preserve the eight-package hierarchy, both parser WASMs and all eight licenses with the exclusions above. The [object importer](../src/sheba/presets/inventory.py) restored the same 1,369 files (16,108,037 bytes) into two empty roots on one machine. Reimport preserved timestamps. The observed tree digest was `57881e16e7f410fd373d915e6a81716e775c0358e5d982a190ee5124cf9a7a72`. A locally generated inventory tests restoration only. Release inputs still require independent verification against upstream artifacts and review of the omissions.

With `JITI_FS_CACHE=0`, direct loading from a restored object and a refused synthetic Bash command, the trace included both parser WASMs, Pi, `fd` and `rg`. No external model was used.

**Offline verification PASS.** The gotgenes rehearsal at commit `eaff372` checked nine pinned archives and 234 members of the extracted host. Its tree digest was `166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd`. It rebuilt the extension tree above in an empty offline environment without lifecycle scripts. Reuse preserved object identities and modification times. Supply a named source directory. A bare 64-character digest as a user path component is reserved by the existing credential checks. Only the private object cache gets a digest-derived name.

**Launcher rehearsal PASS with a test catalog.** Two disposable homes on **one** Linux x86_64 machine each prepared, repeated, launched and removed a fixture entry. The historical `test_offline_standalone_launcher_rehearsal` at commit `eaff372` uses a temporary console and synthetic approval rules. It passed in the checkout and separately with the installed wheel and no mounted Sheba source. All four metadata probes matched native stdout, stderr and exit code, including Pi's exit 1 for `-V`. Two successive ordinary launches used `execveat` with the verified descriptor, loaded gotgenes before the revision 1 footer and displayed the project context marker. The traced process tree made no IPv4 or IPv6 connection attempt through this first display. This observation ends before the first model turn.

**Restart after a task.** The first timed trial exposed a repeat-launch failure. Pi persisted `lastChangelogVersion`, which the dedicated instance validator rejected on the next launch. The [validator](../src/sheba/hosts/pi.py) now permits that marker only for the independently verified version and never edits the settings. The repeat starts below used the same instance.

Machine `hosts.pi.preset_binary` isolates this choice from the ordinary Pi executable. Preview, activation, recovery that enables an entry, and launch bind the complete inventory. The launcher constrains inherited [loader settings](https://github.com/unjs/jiti/blob/v2.7.0/src/options.ts) and checks the executable's file state again immediately before handoff. These checks end at handoff. The archive pins do not cover external `fd` or `rg`. The earlier gotgenes release plan required two physical machines with the final catalog and installed wheel. That plan is historical. No host or third-party archive ships in the wheel.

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
| Explicitly grant the session, then repeat the same write | 1 / 1 with no fresh prompt on repeat | FAIL against the `eaff372` per-action `FR-013` criterion (pre-Guardrails). The operator granted session access, whereas that gotgenes recipe required a fresh decision every time. |
| Remove the forwarding extension, reload and request a write | 1 without confirmation | FAIL for continuous enforcement. This separate probe used a removable wrapper. |

**Provider upgrade control.** Replacing only gotgenes with [54.1.0](https://github.com/gotgenes/pi-packages/blob/pi-permission-system-v54.1.0/packages/pi-permission-system/CHANGELOG.md) reproduced the direct-provider rows above on both display revisions with zero reviewer requests. The new unrestricted mode is another control to exclude in any locked policy. It was not enabled. Provider loss was not retested on 54.1.0.

**Deadline control.** With 54.1.0 and display revision 1, the [production rule validator](../src/sheba/hosts/pi.py) rejected the test-only `promptTimeoutMs=2600` and accepted the same rule shape without it. At 3.5 seconds the accepted configuration still awaited input. With the timer, an untouched prompt expired, but a single down-arrow left the prompt pending at 3.5 seconds. The probe cancelled pending prompts without writes. Require a fixed decision deadline that survives interaction, plus a late-answer test, before claiming expiry. These controls exercised a native fixture, not an admitted Sheba instance.

**Historical disposition.** Remembered grants and extension loss blocked promotion of the gotgenes trial. Keep this evidence with the original provider. Revision 2 smart approval still requires an independently verified manual baseline.

For continuous enforcement, require the host to retain a verified provider or disable the affected tools throughout reload and session replacement. Exercise disappearance, initialization failure and queued actions with independent effect counts. A launch check or footer cannot perform this job after handoff. Preserve the local policy block and the original Pi entry. Never silently substitute a display-only launcher.

### Lightweight manual approval experiment

**Historical research fixture.** The [source-only fixture](../tests/fixtures/pi-manual.mjs) uses distinct tool names and Pi's native factories, an approach also demonstrated by [Permission Groups](https://github.com/brglng/pi-permission-groups/blob/v0.20.1/extensions/permission.ts#L1652-L1685). It adds no external approval dependency. The release catalog and real Pi instances are unchanged.

The [offline PTY experiment](../tests/test_pi_light.py) used the pinned Linux x86_64 Pi 1.10.0 distribution, an exact tool list, no MCP, a synthetic project and a loopback coding model. Only fixed fixture files and one fixed Bash command were eligible. Each mutation had its own final operation, a deny-first selector and a 2.5 s monotonic deadline. Native edit could read an eligible input to compute the proposed content before asking to write. The isolated [reproduction instructions](../specs/004-v03-daily-presets/quickstart.md#lightweight-manual-approval-experiment) require no gotgenes installation.

| Observation | Result and limit |
| --- | --- |
| Deny by default, allow once, cancel, move the selection and wait for expiry | Write and edit each produced 0/1/0/0 writable opens in both variants. Bash in the second variant produced 0/1/0/0 starts with matching file effects. Neither variant contacted a reviewer or MCP. |
| Change the file while the prompt is open | The original confirmation left the intervening change intact. A separate Node test used a simulated UI that still approved after cancellation, expiry, replacement and session changes. All 16 synthetic cases passed. Real session switching remains unverified. |
| Remove the tool provider and reload | No tools advertised. Explicit requests for missing aliases and built-in write, edit and Bash produced no mutations or shell starts. The footer alone could report uncertain readiness. This does not cover the user's direct shell or arbitrary plugins. |
| Ask for an unavailable native edit | Pi's [preview renderer](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/core/tools/renderers/edit.ts) could read a denied file independently of the tool. With a display-only override, loss of that component produced one readable open. Giving each component a renderer with no file access reduced reads to zero with either or both present. Losing both still produced one read. **Continuous protection FAIL / failed.** |
| Cancel before Bash actually starts | [Pi's local backend](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/src/core/tools/bash.ts#L116-L179) awaits directory access after its initial cancellation check. A pre-cancelled call produced zero starts. Cancelling immediately after invoking the backend returned an abort error but recorded one successful Bash start and zero bytes written in this run. An uncancelled control started once and wrote one byte. **Strict cancellation FAIL / failed.** |

The fixture remains available for reproducing these observations. Model changes and tree navigation invalidate it until another session start. [OS isolation](https://github.com/earendil-works/pi/blob/v1.10.0/packages/coding-agent/docs/security.md) remains necessary to constrain what a shell command can do internally.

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

### Guardrails 0.24.2 standalone verification

The 2026-12-22 L2 trial used Linux x86_64, the pinned Pi 1.10.0 standalone distribution with Bun 1.4.4 and Jiti 2.7.0, and the four verified npm archives. Each worker used disposable HOME and XDG roots, a dedicated Pi instance, `PI_OFFLINE=1`, `JITI_FS_CACHE=0` and a capability-restricted network namespace with loopback only. The direct native trial used `--no-approve` to match the managed handoff. Pi displayed `guardrails, permission-gate, pi-footer.ts` in order. The coding endpoint verified the model and project instructions. The trial supplied no extra SDK or extension.

| Check | Observation |
| --- | --- |
| Ordinary coding | Read, write, edit and a harmless Bash command completed without an approval prompt on both helper PATHs. |
| Existing synthetic `.env` and `.env.local` | The coding endpoint received neither canary and both files kept their bytes. Each native edit attempt produced one readable preview open per file. Denied read and write attempts produced zero readable opens. |
| Risky command | Refuse, allow once and refuse produced **0 / 1 / 0** successful process starts and **0 / 1 / 0** marker effects in each run. The test waited 1.1 seconds after each prompt before answering. The command was a disposable mock that appended one marker. |
| Session and reload | A session grant allowed the next identical command without a prompt. Reload and a fresh process prompted again. Both refusals produced zero starts and zero effects. |
| No UI and missing gate | Native print mode blocked the mock command with zero starts and effects. An explicit native control omitting the permission-gate entry produced one start and one effect. |
| Footer | The PTY verified width-specific markers at 60 / 69 / 70 / 90 / 119 / 120 / 130 columns, the CJK project, the branch change and the waiting state at real prompts. The dedicated rendering and lifecycle harness in [tests/test_preset_pi.py](../tests/test_preset_pi.py) verified 1 / 1 / 2 / 2 / 2 / 3 / 3 rows at those widths and listener disposal on reload. |
| Requests and helpers | Each of the two PTY cases made 38 loopback coding requests with zero reviewer, MCP or other unexpected requests. The system-call trace recorded one `fd` execution and one `rg` execution on the helper PATH and zero of each on the PATH without helpers. |

The pre-freeze pinned suite passed five archive and runtime cases plus the interleaved `execve` regression. The installed-wheel trials used a private mount namespace that masked the checkout's `src` directory. The tests supplied the catalog from a disposable console and verified that Sheba loaded from the installed wheel. Both homes prepared, repeated apply without changes, matched native exit status and output for `--version`, `-V`, `--help` and `-h`, completed tasks after restart with `lastChangelogVersion=1.10.0`, removed the launcher, and ran the native control. The second home interrupted activation before publishing the launcher row and recovered the recorded intent. Its cold restoration took 2.02 s and its combined traced interruption and recovery took 9.47 s.

Both installed-wheel homes refused saved project trust and saved parent-directory trust with exit 4, zero native handoffs and zero endpoint requests. The launcher replaced itself through descriptor execution with `execveat` and passed all three extension entries in order. Each traced managed lifecycle run validated the Python audit and checked it alongside the system-call trace. Both observed zero opens of the synthetic ambient auth and session canaries and the dedicated-instance session canary. Both detected a positive-control read of that same dedicated canary. The archive rehearsal also rejected a missing or modified managed component at the launcher boundary.

#### Four-way warm starts

The 48 measured starts rotated the four starting positions across 12 complete rounds. All starts used the same model, project, instance, ordinary read and disabled Jiti disk cache. The clock started at process launch. The first measure ended on PTY input echo and the second when the coding sink received the verified read result. Four separate traced warm-ups were excluded from the timings. Each start made two coding requests. The endpoint recorded zero reviewer, MCP or other unexpected requests. The complete benchmark home trial made 110 coding requests including its lifecycle controls and warm-ups. The initial archive verification and component restoration took 1.93 s. The first traced apply after its preview took 5.70 s.

| Invocation | Warm starts | Input median (s) | Input p95 (s) | Read result median (s) | Read result p95 (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native Pi | 12 | 1.25 | 1.58 | 1.38 | 1.80 |
| Native Pi with footer | 12 | 1.28 | 2.05 | 1.41 | 2.16 |
| Native Pi with Guardrails and footer | 12 | 4.97 | 5.83 | 5.06 | 5.93 |
| Installed-wheel managed `pi-lite` | 12 | 6.83 | 8.85 | 6.94 | 9.09 |

Each traced warm-up counted successful child process creation, excluding threads. The native starts executed `pi` directly. The managed start executed `pi-lite`, `sheba` and `python` in the same process before replacing it with Pi through `execveat`.

| Invocation | Child processes | Extra vs. native | fd executions | rg executions |
| --- | ---: | ---: | ---: | ---: |
| Native Pi | 2 | 0 | 1 | 1 |
| Native Pi with footer | 2 | 0 | 1 | 1 |
| Native Pi with Guardrails and footer | 2 | 0 | 1 | 1 |
| Installed-wheel managed `pi-lite` | 2 | 0 | 1 | 1 |

Using unrounded medians, direct Guardrails added 3.72 s to input echo and 3.67 s to the read result. Managed Guardrails added 5.58 s and 5.55 s, respectively. In the [earlier gotgenes experiment](#pi-standalone-follow-up-on-2026-12-20), direct gotgenes recorded 5.29 / 6.62 s to input echo and 5.54 / 6.86 s to read result (median / p95). The historical managed gotgenes launcher recorded 7.26 / 8.90 s and 7.49 / 9.27 s. The earlier run used a source-backed test console and different permission code. Treat the figures as historical observations across separate runs.

#### Production qualification

The catalog records four stable evidence IDs for the 2026-12-22 observations based on `ff4acda`.

| Evidence ID | Recorded trial |
| --- | --- |
| `pi-r1-ff4acda-pty-with-helpers` | Native L2 `test_pi_guardrails_native_pty[with-helpers]`. |
| `pi-r1-ff4acda-pty-without-helpers` | Native L2 `test_pi_guardrails_native_pty[without-helpers]`. |
| `pi-r1-ff4acda-wheel-laptop` | Disposable-catalog `test_offline_standalone_archives_guardrails_wheel[laptop]`, including the four-way warm-start benchmark. |
| `pi-r1-ff4acda-wheel-workstation` | Disposable-catalog `test_offline_standalone_archives_guardrails_wheel[workstation]`, including the interrupted activation and recovery. |

The production wheel lifecycle passed in two isolated HOME/XDG sets on one physical Linux x86_64 machine. It masks the checkout's `src` and uses the installed `sheba` console and packaged catalog. It covers offline preparation, activation, unchanged repeats, diagnostics, native probe parity, PTY work, trust refusal, dual open audits, independent removal, reinstall with stale-script rejection and native operation after removal. The loopback sinks recorded 6 and 8 coding requests, including native controls, with zero reviewer, MCP or unexpected requests. The dual audits observed zero opens of the synthetic credential and session canaries in the lifecycle and detected the deliberate positive-control read in each home. A second physical machine is optional and remains NOT RUN / `unverified`. The [validation guide](../specs/004-v03-daily-presets/quickstart.md#offline-pi-rehearsal) gives the commands.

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

For every run record test status and capability state [separately](DESIGN.md#status-vocabularies--evidence-ladder-l0l3). The production qualification above applies to the pinned manual terminal combination. The following acceptance criteria also govern future entries.

| Order | Required evidence for the first entry |
| --- | --- |
| A. Adapter and planning | Resolve the pinned Linux x86_64 Pi 1.10.0 standalone and exact Guardrails closure. Verify loader and effective extension order. Demonstrate preview parity with final launch for changed cwd, permissions, policy and arguments. Missing, replaced or mandatory policy must prevent activation, including during recovery. Prove zero writes, lock creation and host execution during preview. |
| B. Ownership and recovery | Kill the process at every intent, script, manifest and activation boundary. Repeat with a hand edit, competing entry update and concurrent revocation. Only a complete authorized revision or explicit non-launchable state may remain. Race help/version probes with removal. No handoff may follow a committed disable for that ID. Test orphan scripts, stale IDs, confirmed retirement after old prune and inaccessible directories. |
| C. Terminal experience | In two isolated homes use the same revision and different local models. Verify project instructions and current model, repeat apply without writes, withdraw A, then launch B and native Pi. Test missing grant, copied clone, redirection and endpoint conflicts. Run the dual zero-secret-open audit with positive controls through handoff. |
| D. Guardrails and footer | In a real PTY verify ordinary reads, writes, edits and harmless commands without prompts. Use synthetic existing `.env` and `.env.local` to check denied tool results and unchanged bytes. Record preview reads independently. For an inert command matching the gate, wait through the input quiet period and count starts and effects across refuse / allow once / refuse. Require 0 / 1 / 0 with zero reviewer requests. Exercise session allowances, a fresh process, no UI, reload and both helper PATHs. Record reload limits and missing-component launch refusal. Resize at 60, 69, 70, 90, 119, 120 and 130 columns with CJK text, branch changes and repeated reloads. |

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

## 8. Pi Daily offline Guardrails

The standard `pi-daily` starter leaves Guardrails off. Its optional manual approval prompts are available for interactive terminals on the pinned Linux x86_64 Pi 1.10.0 standalone distribution. Guardrails 0.24.2 supports session grants. It does not provide continuous enforcement, shell isolation or model-based approval.

At the Guardrails command prompt, pause for **one second** before answering. An early keypress has no effect and restarts the quiet period. **Enter** or **y** allows one execution. **a** remembers that exact command for this session. **Esc** or **n** rejects the request. **s** rejects it and stops the turn. The footer reports session information separately from this decision.

The Daily footer uses the last component of Pi's working directory and the native Git branch and theme. Below 70 columns it fits the directory, model and context usage on one line when possible. At 70 columns it separates identity from usage. At 120 columns it adds a third line for tokens and cost. A dash means no usable estimate.

The standard Daily profile initializes a new managed Pi instance with `"quietStartup": "header"` in `settings.json`. The preview shows this under `initial_settings`. Pi keeps the version and key hints visible and hides the resource list. Run `sheba run pi --profile daily -- --verbose` to inspect the list once. This preference also affects `clean` and direct Pi launches using the same instance. Bootstrap leaves native and previously registered instances alone, even when their settings file is missing.

### Prepare and use

For first-time setup or a one-time upgrade to Daily policy 4, restore the complete original Guardrails 0.24.2 dependency tree, including `node_modules/`, under `${XDG_DATA_HOME:-$HOME/.local/share}/sheba-inputs/pi-lite-r1-source`. For a tree restored elsewhere, add `--guardrails-source DIR` with its canonical absolute path to both bootstrap commands. Import is offline. Sheba does not retain the source path.

If you have the release archives instead, use the [offline preparation script](../scripts/prepare_pi_offline.py) from a source checkout. Place `pi-linux-x64.tar.gz`, `pi-guardrails-0.24.2.tgz`, `pi-utils-settings-0.24.3.tgz`, `pi-utils-ui-0.6.1.tgz` and `sh-0.4.1.tgz` in a private archive directory. Set `ARCHIVES` to that directory and `PI_DIST` to the extracted directory containing the Pi executable and its companion files. Keep those directories and the new output tree separate and outside Git worktrees.

```sh
uv run --frozen --offline python scripts/prepare_pi_offline.py \
  --archives "$ARCHIVES" --host-dir "$PI_DIST" \
  --output "${XDG_DATA_HOME:-$HOME/.local/share}/sheba-inputs/pi-lite-r1-source"
```

Use your existing Pi instance selection for both bootstrap commands. When Daily already has Guardrails enabled, reimporting preserves a different default profile and leaves its instance binding alone. Review the selected instance and any updates to exported launchers in the dry run before applying.

```sh
sheba bootstrap pi --profile daily --with-guardrails --dry-run --json
sheba bootstrap pi --profile daily --with-guardrails
sheba check --host pi --profile daily --surface terminal-tui --json
sheba run pi --profile daily
```

- `--guardrails` is an alias for `--with-guardrails`. An explicit source requires opt-in. With no explicit source, bootstrap can reuse a verified policy 4 sealed copy without the original files.
- Plain bootstrap skips both source and cache checks. An existing opt-in survives. Its materialization is reported as `not_checked` and its qualification as `unverified` until separately checked.
- A Guardrails blocker cancels the entire bootstrap plan. The preview lists only existing unchanged launchers, identifies the standalone blocker and withholds the T3 candidate. For `tree_invalid`, check the store location, parent `node_modules`, permissions and sealed contents before attempting recovery.
- Inspect `readiness.launch.pi.guardrails` for the requested and planned state, version, materialization, qualification and blocker detail. A successful preview does not prove that a live session prompted.
- RPC, print and JSON launches exclude the Daily extension and skip its cache checks. RPC approval stays with the client. Caller, plugin and discovery paths receive no Daily qualification. RPC can filter discovered Guardrails entries while retaining ordinary extensions.

### What the launcher checks

Only `profiles.pi-daily.pi.guardrails = true` on `terminal-tui` uses this qualification. The launcher requires a known workspace and terminal input and output. It checks the exact Pi distribution and sealed tree, rejects caller `--no-extensions`, and checks for policy overrides at the agent and workspace ancestor paths using metadata only. A missing policy 4 object blocks launch with exit 4 and reports `source_missing`, even if an earlier sealed copy is present. A conflicting extension, delegate or `guardrails.json` also blocks launch with exit 4. Endpoint-lock conflicts take priority with exit 2.

The launcher disables automatic extension loading and supplies only the selected `builtin:codemode`, then `guardrails`, `permission-gate` and the optional footer, in that order. It removes inherited loader overrides, checks for shadow dependencies and revalidates the plan before handoff. Each footer and codemode combination requires its own L2 evidence. All four policy 4 combinations have `passed` on the pinned Linux x86_64 build. Guardrails bootstrap and terminal launch block with `evidence_missing` when qualification is missing.

Daily launcher policy 4 retains the policy 2 loader and cache settings. It selects Bun's native loader for two subtrees of the verified Guardrails package via `JITI_NATIVE_MODULES` (`@aliou/pi-guardrails/src/core` and `@aliou/pi-guardrails/src/shared/config/migration`). Pi continues to load the extension entry points and provide virtual SDK modules. The launcher sets `JITI_FS_CACHE=0` and `BUN_RUNTIME_TRANSPILER_CACHE_PATH=0`. The qualification key includes all three exact values. A state directory that would make Jiti's path matcher apply to the entire package blocks launch.

Bootstrap verifies the entire original 283-file tree before deriving the managed copy in memory. The derivation keeps only the `Panel` and `truncateToWidth` exports in `@aliou/pi-utils-ui/src/index.ts` and removes the array editor, fuzzy multi-selector and path array editor re-exports from `@aliou/pi-utils-settings/src/index.ts`. It adjusts three Guardrails UI files. All other files are byte-for-byte identical to the original tree, including the two extension entry points, `defaults.ts` and the license files.

Settings and Examples each use 16 content rows. Add policy uses an eight-row minimum and shows up to five patterns at a time. In a pattern form, press **Enter** to advance through fields and submit the pattern. **Ctrl+R** toggles regex. **Tab** navigates wizard steps and **Esc** cancels the wizard.

In **Add policy → Review**, press **Enter** with a name and at least one pattern to add a draft and open its editor. **Esc** returns from that editor to Settings, where an asterisk marks each unsaved scope. **Ctrl+S** saves all dirty scopes, including changes on other tabs. Use **Memory** for a temporary trial. A saved Memory rule lasts for the current process. Saving Local or Global rules can leave a `guardrails.json` override that blocks the next managed Daily launch.

In a long Examples Review, press **↑** or **k** to scroll up and **↓** or **j** to scroll down. The displayed system path uses `~` for the home directory and preserves the file name when it shortens a long path. This affects display only.

Pi Daily seals the verified derived tree under `$XDG_STATE_HOME/sheba/pi-daily/v1/guardrails/<tree_sha256>/`. Parent directories use mode `0700`. The sealed tree uses `0500` directories and `0400` single-link files owned by the user. The upgrade leaves the source, earlier sealed copies and Pi Lite r1 intact. A failed setup can withdraw a newly published, unchanged copy. It preserves pre-existing or modified objects and reports incomplete cleanup.

| Preparation or qualification input | Pinned value |
| --- | --- |
| Pi executable SHA-256 | `751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2` |
| Distribution tree SHA-256 | `166feba72473c362821dabd11b56db4e8a7d1deaad372feba6991d9c621bfabd` |
| Runtime and loader in the release manifest | Bun 1.4.4 and Jiti 2.7.0 |
| Original Guardrails source tree SHA-256 (bootstrap input) | `1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68` |
| Sealed Guardrails tree SHA-256 (policy 4 launch input) | `0cf87eb04e69eb8f7d9bd55a17d9eb8c8219b08f4d70272c400dbb1c12f7e46c` |
| `defaults.ts` SHA-256 | `8a89cb1f3de418a90f1ea46d4d1b77f7b9d4f8ce080e35d5787e819a45bc290c` |
| Daily footer SHA-256 when enabled | `0bde5c50d5cc4645d0c597364453ef956f419d89d82d714cbacc2f1b4e497676` |

The distribution's `package.json` declares Jiti 2.7.0. Its embedded debug banner reports 2.6.1. The exact executable and distribution digests above identify the tested build. Neither version string alone establishes compatibility.

### Historical policy 3 terminal observations

The policy 3 sealed tree SHA-256 was `7005b67ca13c324121df521ce0190a75a4a3899d951db70763a0f293b2025e73`.

A native PTY and a loopback coding fixture exercised all four footer and codemode combinations. On 2026-12-27 the six `v031_daily_guardrails` tests passed on the pinned standalone build with policy 3. The TUI cases verified the derived tree, supplied conflicting loader and cache variables and checked that the inherited cache directory stayed absent. The command named `sudo` was a harmless local counter. No privilege change was involved.

- Direct command refusal, one-time approval and refusal produced **0 / 1 / 0** effects. Direct reads of the synthetic `.env` were blocked.
- In both codemode-enabled combinations, nested `tools.bash` produced the same counts. Nested `tools.read` rejected the synthetic `.env` and read the ordinary file. The tested dynamic imports of `node:fs` and `node:child_process` failed.
- With both components enabled, a session grant allowed an unprompted repeat. Reloading the extensions and starting a fresh process each restored the prompt. Both refusals had zero starts and zero effects. A policy override blocked launch before Pi started.
- The native control that loaded only the Guardrails entry without `permission-gate` produced one start and one effect. RPC, print and JSON checks also covered absent and corrupt caches.

### Four-way startup benchmark (`pi-daily`, 2026-12-27)

Measured in a non-root Linux loopback namespace using the pinned Pi `1.10.0` binary, restored Guardrails `0.24.2` tree, `PI_OFFLINE=1`, `JITI_FS_CACHE=0`, `fd` and `rg` available on `PATH`, the same model/workspace/ordinary read fixture, and a loopback coding sink. Initial offline import (`sheba bootstrap pi --with-guardrails --guardrails-source ...`) took `1.443 s` for preview and `2.863 s` for apply. Cold starts ran once per condition before four excluded traced warm-ups and 12 complete rotated warm rounds (nearest-rank p95 over `n=12` samples). Each start issued exactly 2 loopback `POST /v1/chat/completions` coding requests (`112` total across `56` starts, `0` non-chat / reviewer / MCP requests).

| Invocation | Cold input (s) | Cold read (s) | Warm `n` | Input median (s) | Input p95 (s) | Read median (s) | Read p95 (s) | Child procs (warm-up) | Extra vs. native |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Native Pi | 1.077 | 1.334 | 12 | 0.619 | 0.864 | 0.840 | 1.114 | 2 | 0 |
| `clean` (`sheba run pi --profile pi-clean`) | 1.820 | 2.037 | 12 | 1.686 | 2.383 | 1.916 | 2.620 | 4 | +2 |
| `daily` (`guardrails = false`) | 2.013 | 2.331 | 12 | 2.324 | 3.196 | 2.580 | 3.474 | 4 | +2 |
| `daily + Guardrails` (`guardrails = true`) | 5.055 | 5.288 | 12 | 4.617 | 6.018 | 4.867 | 6.353 | 4 | +2 |

The four traced warm-ups each recorded one `fd` and one `rg` invocation. Managed launches also recorded `sheba` and `python3`. The [earlier Pi Lite r1 measurements](#four-way-warm-starts) used a different launcher and configuration.

### Daily footer and startup follow-up (2026-12-27)

A separate Python profile stopped at the final handoff with Guardrails enabled. It recorded three full executable hashes and three distribution checks, down from five each on `a8650bf`. Each planning pass can reuse its own complete distribution check for the same binary, target and denied roots. The locked pass and final descriptor check remain independent. Daily manifest parses fell from twelve to three by sharing a single parse within each batch and verifying each file.

The follow-up alternated builds and Guardrails settings in a 90 × 26 VTE terminal with the same isolated instance, Pi distribution, Chinese working directory and loopback model. After one excluded warm-up per condition, each of 12 rounds started a fresh process for all four conditions. Times start at terminal child creation and include visible input echo and the first displayed README result. Each read used two loopback coding requests. Some runs overlapped local tests.

| Daily build | Handoff median (s) | Input median / p95 (s) | Read median / p95 (s) |
| --- | ---: | ---: | ---: |
| Baseline | 1.595 | 2.649 / 3.661 | 2.783 / 3.898 |
| Updated | 1.620 | 2.440 / 3.401 | 2.563 / 3.593 |
| Baseline with Guardrails | 2.076 | 5.200 / 6.174 | 5.411 / 6.279 |
| Updated with Guardrails | 1.564 | 4.886 / 6.926 | 5.009 / 7.090 |

The updated build reached visible input sooner in eight of twelve pairs for each setting. With 12 samples the nearest-rank p95 is the maximum. The slowest updated Guardrails run spent 2.144 s before handoff and 4.782 s from handoff to input. Guardrails tail latency remains open.

### Guardrails loader and first screen (2026-12-27)

In an isolated diagnostic launch of the two upstream entries, Jiti reported 188 transforms with the previous policy and 138 with policy 2. Neither run reported a fallback. Separate file traces showed the same 107 distinct JS and TS file paths under the restored tree, no writable opens and no network connections. These counts describe direct loading only. The Daily terminal tests above exercised the actual managed entry points.

The timing comparison used the preceding footer build as the baseline. Both builds ran with Guardrails, codemode, the footer and the same `header` preference. Each batch excluded one warm-up per build, then alternated launch order for 12 pairs in the same 90 × 26 VTE terminal. The second batch reversed the starting order. The first overlapped other tests. Each run echoed a Chinese request and completed a local README read through two loopback coding requests. Timing excluded debug logging and tracing. The samples predate the additional native credential conflict check.

| Elapsed seconds, 24 pairs | Previous median / p95 | Policy 2 median / p95 | Faster pairs |
| --- | ---: | ---: | ---: |
| Launcher start to Pi handoff | 1.353 / 1.964 | 1.585 / 1.949 | 9 |
| Pi handoff to visible input | 3.199 / 3.729 | 2.924 / 3.442 | 17 |
| Launcher start to visible input | 4.629 / 5.475 | 4.488 / 5.301 | 13 |
| Launcher start to first read result | 4.752 / 5.607 | 4.644 / 5.453 | 13 |

Each row uses its own median and nearest-rank p95. The median time after handoff improved in both batches. The higher median before handoff offset much of that gain. The two batches had 6 and 7 faster end-to-end input samples out of 12 respectively. These are local observations with substantial run-to-run variation.

On a fresh managed instance the default screen retained the version and key hints at 58, 90 and 126 columns. A one-off `--verbose` launch showed the resource paths. The following launch hid them again. With the real approval dialog an immediate Escape left the request pending. Escape after a one-second pause refused it. The synthetic command counter advanced only on single approval.

### Python launcher and wheel installation (2026-12-27)

Each `load_catalog` call rereads the packaged file and checks the catalog name. Identical bytes can reuse a parsed catalog within the process. Each store comparison resolves both paths anew and compares distinct lexical and canonical paths in both directions. The pinned executable and its distribution are still verified before locking, under lock and at final handoff.

Before the projection change below, we rotated four wheel installations over 12 rounds with a fresh CPython 3.12 process per measurement. Median CPU time from CLI import to just before native execution fell from 1.339 to 1.284 s with the catalog and path changes. With `uv pip install --compile-bytecode`, it fell from 1.072 to 0.990 s. Precompiling accounted for most of the combined improvement. Neither installation mode writes bytecode at launch.

Projection decoding and encoding now share the field names of five fixed record types. Every decode still checks the values and the exact set of keys. With a synthetic index containing 84 live generations, a complete decode and encode took 35.52 ms of CPU time before the change and 30.19 ms after it (medians of 16 alternating pairs). Every result matched the input bytes.

Both terminal batches used policy 2 with the native credential check, Pi 1.10.0, Guardrails 0.24.2, the footer, codemode and the same compact header. In each batch we excluded one warm-up per build and alternated order for 12 pairs. Each launch in a 90 × 26 VTE terminal echoed Chinese input and read a local README using a loopback model fixture. Times start at launcher creation. With 12 samples, nearest-rank p95 is the maximum.

| Batch | Elapsed seconds | Previous code, ordinary install, median / p95 | Updated code, precompiled install, median / p95 | Faster pairs |
| --- | --- | ---: | ---: | ---: |
| Catalog and paths | Pi handoff | 1.522 / 1.812 | 1.157 / 1.310 | 12 |
| | Visible input | 4.809 / 5.813 | 4.429 / 4.836 | 11 |
| | First read result | 5.022 / 6.040 | 4.609 / 5.010 | 11 |
| Including projection fields | Pi handoff | 1.537 / 1.802 | 1.175 / 1.300 | 12 |
| | Visible input | 4.471 / 6.912 | 4.098 / 4.560 | 10 |
| | First read result | 4.633 / 7.074 | 4.298 / 4.731 | 10 |

The second batch started with 84 live generations. Compare builds within each batch because the shared disposable instance accumulated state. Most of the gain came before handoff. Median time from Pi handoff to visible input remained about three seconds. These local samples exclude remote inference and do not establish a latency guarantee.

### Daily policy 3 startup and interaction (2026-12-27)

In a separate diagnostic run, the two Guardrails entries required 76 Jiti transforms, down from 138 with policy 2. Neither run reported loader fallback. We kept the two upstream entry points separate. A faster experimental bundle embedded the approval defaults and would require its own build chain and qualification.

We tested two precompiled wheel installations with the same isolated Pi instance, synthetic Git workspace, 90 × 26 VTE terminal, compact header, footer and codemode. Each batch alternated 12 pairs of fresh processes after one excluded warm-up per build. The second batch reversed the starting order. Each process echoed Chinese input and read a real local README at the request of a loopback model fixture. Other checks ran concurrently. Times below are elapsed seconds from launcher creation across 24 pairs, with nearest-rank p95.

| Milestone | Policy 2 median / p95 | Policy 3 median / p95 | Faster pairs |
| --- | ---: | ---: | ---: |
| Pi handoff | 1.038 / 1.136 | 1.060 / 1.370 | 8 |
| Model and input area visible | 4.008 / 4.596 | 3.421 / 3.718 | 23 |
| Chinese input echoed | 4.065 / 4.665 | 3.478 / 3.777 | 23 |
| First read result visible | 4.239 / 4.827 | 3.654 / 4.015 | 23 |

The gain came after handoff. Median time from handoff to visible input fell from 3.047 to 2.392 seconds. The median paired reduction in launch-to-echo time was 0.650 seconds in the first batch and 0.649 in the second. These are local observations with no remote inference.

In separate visual checks, text typed as soon as the first content appeared stayed in the editor exactly once until cleared. Settings, examples and onboarding opened and cancelled without creating a Guardrails override or contacting the model. At 90 × 26 both versions clipped the settings title and the bottom border of the examples panel. At 90 × 36 both were visible. The approval dialog fit at 90 × 26 and Escape after the initial key delay prevented execution.

### Policy 4 terminal observations (2026-12-27)

The installed wheel and the source checkout each passed the same six `v031_daily_guardrails` tests against the pinned Pi 1.10.0 standalone build. In all four footer and codemode combinations, rejecting a command, allowing it once and rejecting the repeat produced **0 / 1 / 0** effects. Both codemode combinations matched those counts for nested calls. The command used a harmless local counter. Omitting `permission-gate` in a separate native control produced one effect. RPC, print and JSON continued to run with the terminal cache missing or corrupt.

In a GTK VTE terminal, Settings and Examples kept their titles, borders and shortcuts at 90 × 24, 90 × 26 and 90 × 36. At 24 rows we entered seven patterns, toggled regex, edited the last pattern and cancelled from Review. At 26 rows we scrolled through all 40 lines of the Examples review and resized the terminal without losing the last item. Early Chinese input appeared exactly once. Dismissing a command prompt with Esc left the counter unchanged.

In a separate Memory trial, Enter on Review created a draft, and Ctrl+S in Settings saved it. Reopening Settings showed the rule in the same process. Restarting Pi cleared the rule. These menu interactions sent no model requests and created no project or instance override. The trial did not save changes to Local or Global.

We alternated two precompiled wheel installations for 12 pairs of fresh processes after one excluded warm-up per build. Both used the same isolated instance, synthetic Git workspace, compact header, footer, codemode and 90 × 26 VTE terminal. Each read used two loopback coding requests. Times are cumulative seconds from launcher creation. With 12 samples the nearest-rank p95 is the maximum.

| Milestone | Policy 3 median / p95 | Policy 4 median / p95 | Pairs faster with policy 4 |
| --- | ---: | ---: | ---: |
| Pi handoff | 1.738 / 2.641 | 1.812 / 2.214 | 7 |
| Model and input area visible | 6.271 / 7.289 | 6.130 / 7.194 | 8 |
| Chinese input echoed | 6.351 / 7.412 | 6.202 / 7.275 | 8 |
| First read result visible | 6.684 / 7.751 | 6.481 / 7.550 | 8 |

Median handoff took 74 ms longer, while the first screen appeared 141 ms sooner. Some launches overlapped other tests. The differences are small relative to the variation between runs. Compare the two builds within this batch only.

### Manifest validation and projection growth

Path validation now checks each repeated segment once per manifest parse. A 32-pair CPU measurement on the same catalog reduced median parsing time from 24.71 to 13.36 ms. In 16 alternating terminal launches ending at Pi handoff, the median paired reduction was 25.9 ms elapsed and 19.7 ms of CPU time. These measurements isolate the manifest change. The launcher still reads and hashes the complete executable three times and does not reuse file verification across launches.

A separate synthetic Pi workload used three skills, one rule and seven outputs per generation. With 600 live generations the index occupied 1,557,671 bytes and publishing one more generation took a median 1.397 seconds over five runs. Ordinary reconciliation kept the live generations. Explicit scoped sync removed 600 superseded generations while retaining the latest matching one and three unrelated controls. A repeat sync made no changes. In this fixture the 606th publication exceeded the 1,572,864-byte limit and stopped before staging. Actual capacity depends on the encoded records. No automatic pruning was added.

The follow-up measured the same workload before and after reusing the validated index bytes for the preparing and live writes under the state lock. Both writes still validate their new record and the index-wide constraints. With 600 live generations, median locked publication time fell from 1.538 to 0.806 seconds over five runs per build. CPU time fell from 1.112 to 0.547 seconds. The one-generation measurements were noisy (23.2 and 65.8 ms). A separate 20-pair alternating check at that size gave 32.9 and 32.7 ms. Both builds admitted 605 generations in the fixture and stopped at 606.

During launch, reconciliation and publication each read the index and inspect the projection tree under the same state lock. Publication can reuse the decoded index once if the first read passed validation, its bytes were canonical, reconciliation left the index unchanged and the second read returned identical bytes. A new launch starts with no saved result. Destination checks compare absolute path components and still resolve each forbidden root as it is checked.

We measured reconciliation plus publication on the same synthetic workload in eight alternating pairs per size. This test isolated index reuse before the path comparison change. With 600 live generations, median process CPU time fell from 1.050 to 0.752 seconds. With one generation it was about 19 ms in both builds. At 100 generations all eight pairs used less CPU, but the median paired change in elapsed time was 8 ms slower. These measurements exclude Pi startup.

If launch reports `projection_index_capacity_reached`, close sessions that still depend on older resources. Review possible native settings writes before using `sheba sync --host HOST` in the affected workspace. Include `--profile PROFILE` for a named profile. Ordinary sync can retire old generations while retaining their writable slots. If slots remain exhausted, read `sheba sync --help` before considering index-wide tombstone cleanup.

### Startup with accumulated Daily resources (2026-12-29)

We compared precompiled wheels before and after both optimizations in a 90 × 26 VTE terminal. Both used Pi 1.10.0, Guardrails 0.24.2 with policy 4, codemode, the footer and compact header. Each batch alternated 12 pairs of fresh processes after one warm-up per build. A loopback model requested a local README read and answered from its contents. The small batch accumulated records naturally and overlapped some regression tests. The larger batch restored the same 500 live records before every timed launch and verified that each launch preserved them and added exactly one live record.

Times are median / nearest-rank p95 seconds from terminal child creation. With 12 samples p95 is the maximum.

| Prior records | Event | Before | After | Faster pairs |
| --- | --- | ---: | ---: | ---: |
| 2–25 | Pi handoff | 1.578 / 2.109 | 1.600 / 2.493 | 6/12 |
| 2–25 | First screen | 7.063 / 7.971 | 6.438 / 7.790 | 8/12 |
| 2–25 | Read result | 7.485 / 8.398 | 6.924 / 8.197 | 7/12 |
| 500 | Pi handoff | 2.095 / 3.270 | 1.918 / 3.164 | 8/12 |
| 500 | First screen | 6.561 / 7.777 | 6.069 / 7.419 | 9/12 |
| 500 | Read result | 6.926 / 8.120 | 6.474 / 7.938 | 9/12 |

With 500 records, process CPU time through handoff fell in 11 of 12 pairs, with a median paired saving of 170 ms. The small batch showed no consistent handoff improvement. Much of the observed first-screen difference in both batches occurred after Pi took over. Host and extension code were identical, so the timing difference cannot be attributed entirely to the launcher. Compare builds within each batch only.

### Disable or switch profiles

Run `sheba run pi --profile clean` for a launch without Daily additions. To keep the other Daily features, set `guardrails = false` under `[profiles.pi-daily.pi]` in the Machine configuration and check the terminal plan again. Restart Pi to pick up the change. Disabling the option leaves the sealed copy in place.

Real T3 Code L3 is `NOT RUN` / `unverified`. This run used the restored dependency tree. The separate Pi Lite r1 five-archive regression and Codex 0.179.0 tests were `BLOCKED` / `unverified` for lack of those inputs.
