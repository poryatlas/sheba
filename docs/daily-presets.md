# Daily presets for Sheba

**Proposed v0.3 supplement · 2026-12-19 · base `cb8c3b2`**

Status **design for review**. All preset commands, examples and tests below describe proposed work. The [product contracts](DESIGN.md), [constitution](../.specify/memory/constitution.md) and [release gates](../ROADMAP.md) still govern. This proposal assigns no package version and leaves v0.4 for `sheba.nvim`.

## 1. What a user should get

Prepare **one Pi terminal entry** on a laptop and a workstation. Use `pi-lite` in either terminal. See the model, branch, remaining context and requests for confirmation. Keep each machine's own Pi instance, model routes and permissions. Remove the entry from either machine without disturbing native `pi`, the other machine or hand-written Sheba configuration.

| Profile | Intended difference | Delivery |
| --- | --- | --- |
| clean | Zero additions from the preset. Existing host, project and orchestrator resources can still be present. | Use the existing entry as a comparison where appropriate. No new alias. |
| lite | A responsive footer and one manual confirmation extension. One agent, no classifier, extra skills, MCP servers, rules or background services from the recipe. | First candidate, standalone interactive Pi only. |
| full | On request, review an exact diff, receive human annotations and return feedback to the agent. | Separate gate using [ReviewBridge v1](DESIGN.md#52-neovim-ai-diff-review-plugin-interface-reviewbridge-v1). No placeholder entry. |

These are independent flat profiles. An approval choice is a machine decision. Selecting a richer profile grants no additional authority. A machine requiring continuous enforcement cannot use this candidate, including as a fallback.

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
| `sheba preset apply pi-lite [--revision ID] [--instance ID] [--source DIR]` | Prepare or replace this entry. Omitted options retain the installed selection. On first use default to the packaged revision. `--source` names an already prepared local artifact tree. |
| `sheba check --preset pi-lite [--cwd DIR] [--json]` | Resolve the installed entry and its terminal restrictions for the chosen directory. `doctor` shares the result. Reject conflicting host/profile selectors. Keep `--entry` as an evidence label. |
| `sheba preset remove pi-lite` | Disable this installation first, then withdraw its unchanged launcher and ownership row. Repetition is safe. |
| `sheba preset recover pi-lite` | Reconcile only the recorded incomplete operation. Existing native `sheba recover` retains its own scope. |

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

The base Machine schema has no mandatory-approval field. For this proposal the machine operator declares the requirement once per Pi instance. Store it in an owner-only local record at `$XDG_STATE_HOME/sheba/v1/presets/policy/<instance>.json`, independent of recipe revisions. Bind it to the Machine instance ID and verified root identity. Only the local operator can supply this decision. A recipe, project, grant or installation confirmation cannot set or weaken it. Sheba cannot infer an organization's requirements from Pi.

- **Unknown.** Missing or mismatched identity blocks activation and ordinary launch. On first use the operator can explicitly accept optional prompts after seeing the reload limitation. Stage that choice until installation is confirmed. Under lock, create the `assistance-ok` record only if still absent, then recheck it before activation. Automation requires a preconfigured record. A dry run only reports the missing decision.
- **Mandatory.** Refuse this candidate even when all components are present. Preserve stricter host restrictions. A user who cannot determine the applicable policy should leave the choice unset.
- **Assistance accepted.** Recheck the live record and instance identity under the common lock at apply, any recovery that would activate an entry, and every ordinary launch. A malformed or untrusted record blocks use. Never roll this decision back with a recipe. Withdrawal remains available regardless of policy.

The operator can provision `mandatory` independently or withdraw acceptance by removing the local record. Show its exact path and current value in diagnostics. Apply and recovery never overwrite a policy, and recovery cannot recreate missing acceptance. Changes affect subsequent handoffs. Already-running Pi processes must be restarted.

### Component preparation

Use the release's independently verified component manifest. Include host and loader versions, OS and architecture, extension version, exact entry point, dependency tree and file digests, permitted modes, peer dependencies, license and notices. Treat any supplied tree as untrusted until verified against this manifest. An external maintainer or host package manager supplies the offline tree. Sheba publishes no third-party npm lock.

Import only verified public components into immutable, digest-addressed directories under `$XDG_DATA_HOME/sheba/presets/objects/`. Follow [safe local I/O](DESIGN.md#72-threat-model-safe-local-io--secret-boundaries). Reject overlaps with Git, native instances, exports and projections, links, unexpected files, incompatible peers and duplicate Pi SDKs. Test cold offline restoration with empty caches, install scripts disabled, the TypeScript loader and actual parser initialization. Keep third-party notices with the artifacts.

Require a separately prepared Pi instance with matching manual rules. If absent, show the required instance setup and the corresponding local source or policy mismatch. No implicit login, account copying, native settings writes or runtime package installation. Daily launch uses the pinned local inputs offline. Any shared native write remains subject to independent per-target admission.

## 3. Launch and approval

**Before handoff.** A preset script carries a public name and installation ID through a dedicated internal command, then uses the existing [launch core](../src/sheba/shims.py). An older CLI must reject the unknown command before forwarding arguments. Preserve recursion detection and exact help/version passthrough. For every handoff, including these probes, hold `state.lock` from the final check of active status, installation ID, launcher ownership and trusted binary identity through `execve`. Valid probes still run before project configuration and grant checks, with the fixed minimal environment and no extra stdout.

For ordinary starts require interactive stdin and stdout. Reject print, JSON, RPC, project trust overrides, injected extensions, conflicting profiles and unsupported subcommands. Authorize the final working directory, caller arguments, ordered extension sources, dependencies, model and endpoint. Apply clone identity, grant and environment filtering exactly as for other launches. Recheck current activation and authorization under `state.lock` through handoff, including public launches without projections. The current fast path for those launches needs a preset-specific check. Keep locks close-on-exec and add no supervisor.

The Pi adapter must demonstrate that only the two selected local extensions load, with no package discovery, MCP or classifier. Test explicit local `-e` entries with `--no-extensions`, `--no-mcp`, offline mode and `--no-approve`. The last flag controls project trust. Check actual project instructions, saved parent trust, session location and override behavior independently. If an endpoint lock rules out active extensions, keep the lock and refuse this entry.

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

## 4. Publishing and withdrawing one entry

**Decision.** Use a dedicated directory, the existing [v1 ownership manifest](../src/sheba/shim_state.py), and a separate record for activation. This preserves one authority for launcher ownership and one point at which a prepared revision starts to work. Full export rewrites unrelated records. Independent script ownership would require revising [the shim contract](DESIGN.md#32-t3-code-exported-launchers-sheba-export-bin--invocation-topologies).

| Location under the Sheba XDG roots | Responsibility |
| --- | --- |
| Data `preset-bin/pi-lite` | Fixed executable per installation. Render with the existing management marker, absolute Sheba path and literal arguments. Never embed configuration or secrets. |
| State `v1/shims.json` | Exact script digest, name, host, profile and Sheba binary in the existing directory map. Keep the closed schema unchanged. |
| State `v1/presets/pi-lite/entry.json` | Installation ID, revision reference, status and pending intent. An intent binds operation, previous and expected target identities, digests and manifest row. Keep immutable, digest-checked flat bindings separate from the record. |

Use private directories (0700), data records (0600) and owner-executable launchers. Before writing, check the entire reserved and configured name set, existing registered targets, canonical directory identities and hand-written references. Refuse collisions without taking ownership. New bulk exports and pruning must reject targeting the reserved preset directory, including aliases. The selective publisher reuses the same checks and merges only its own row under the common lock.

1. **Prepare.** After confirmation, stage verified immutable inputs off the launch path. Acquire `state.lock`, re-read the confirmed inputs, then persist intent before publishing any visible file. A changed input stops the operation. Staging alone never activates anything.
2. **Install.** Record `preparing`, publish the fixed launcher without replacing a foreign file, insert its manifest row, then atomically publish `active` with the selected binding. The last step alone enables use. All earlier states reject launches, including metadata probes.
3. **Change revision.** Keep the launcher and installation ID fixed. Keep the current valid binding until the atomic switch. A changed Sheba executable location requires explicit removal and reinstallation for this first release. Reapplying a prior revision requires fresh checks against current policy and grants.
4. **Remove.** First commit `disabled` with cleanup intent. Delete the launcher only when its marker, digest and owned file identity match, then remove its manifest row. Keep a disabled record until cleanup finishes. Drift leaves the entry disabled, preserves foreign bytes and reports exit 4. Preserve original artifacts, hand edits, shared or possibly live objects, host preferences and sessions. Reinstall with a fresh ID.
5. **Recover.** Under the same lock, compare each target with the recorded before and after states. Complete a verified pending install only with still valid confirmation and authorization. Otherwise undo only provably owned unpublished changes. Finish a committed switch or removal forward. An unexpected third state stops cleanup and preserves evidence. Never restore an entire old manifest, grant, consent or private projection. Unrelated directory updates must survive.

**Lost ownership.** An old CLI explicitly targeting this directory can still prune it. Exclude that mixed use from compatibility claims. A missing or changed ownership record blocks launch. Use confirmed `preset remove pi-lite` to retire an installation even when no transaction is pending. Under lock, disable it first. If both file and row are absent, close the operation. If only the exact owned row remains, remove that row and finish. Preserve any unowned file or conflicting row and report its path. Have the owner move the file aside or reconcile the row, then repeat removal. Never claim a file by digest alone or use force. A subsequent apply gets a new ID.

A registered directory that cannot be traversed can also block other launchers through shared recursion checks. Preserve the check, explain how to restore access, and keep independent grant revocation usable. Recovery covers interrupted processes within the existing local filesystem model.

## 5. Host and feature gates

Select the latest stable release for each target platform when qualifying a candidate. Record the platform, exact artifact digest, runtime, loader, extension set, instance type, entry and test date. A new release starts with unverified capabilities. Preserve earlier evidence under its original version. Never transfer a native write window by changing a version constant.

| Host | Upstream snapshot on 2026-12-19 | Promotion condition |
| --- | --- | --- |
| Pi | [1.10.0](https://github.com/earendil-works/pi/releases/tag/v1.10.0) | First candidate. Recheck the [adapter](../src/sheba/hosts/pi.py) separately for terminal, RPC, projections and native writes. On the base commit ordinary RPC answered, adding a skill exited 4. |
| Codex | [0.179.0](https://github.com/openai/codex/releases/tag/rust-v0.179.0) | Separate standalone and app-server qualification. Keep native status, permissions, diff and review guidance until there is a verified benefit to exporting an entry. |
| AGY | [1.6.1 in the Linux amd64 manifest](https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_amd64.json) | Verify terminal resource selection, directory ownership, approval interactions and duplicate skills. Recheck ACP arguments, authentication and selection independently. |
| DSH | [0.3.0-rc.4](https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.4), prerelease | Retain the adapter. Stable admission stays BLOCKED / `unverified` pending a verifiable native release. Exclude wrappers. |

OMP is outside the maintenance plan. No adapter, preset, extension qualification, migration or cleanup is planned. Leave existing installations and user data untouched.

**Codex continuity.** The base [renderer](../src/sheba/hosts/codex.py) can place persistent state in a per-launch resource directory. Isolated 0.178.0 observations motivate four tests on the new candidate. Sheba blocked both launch types with and without a skill on 0.178.0. No 0.179.0 runtime claim follows from these observations.

- Keep the instance home stable through two restarts and resume a synthetic task with the same preferences. Separate durable state from disposable resources. Never copy login files or inspect session storage.
- Two processes sharing one home saw the same directory changes and retained stale names after removal. Exclude shared directory edits as an entry switch. Avoid relying on the deprecated `-c` configuration override.
- Only a cooperating client that controls the full list may try [`skills/extraRoots/set`](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/app-server-protocol/src/protocol/common.rs#L995). The earlier test isolated two processes but exposed the root to both projects in one process. Admit only public content. A launch shim cannot manage future RPC calls. Preserve other roots and refuse conflicting ownership.
- Test a new task **before** listing skills or forcing refresh. Check exact source path, same-name alternatives, implicit visibility, explicit body selection and resumed history separately. A resumed task can resend a previously loaded body after file removal. Tell users to start a new task to exclude that history.

**Other independent gates.** Each item below can stay unavailable while the terminal preset ships.

- **T3** owns its approval bridge. Verify discovery, first turn, replacement, cancellation and resume in a real thread. Require exactly one effective human decision for each successful action that needs it. Ordinary RPC cannot establish T3 behavior.
- **Model assistance** may later trial [classifier 0.7.2](https://www.npmjs.com/package/pi-permission-classifier/v/0.7.2). Separate installation, clone grants, native trust and consent to send data. Bind consent to clone identity and grant generation, entry, instance, policy and plugin digests, route, model and data categories. Show possible transfer of user text, tool arguments and instruction excerpts, expected costs or unknowns, and the fallback policy. No implicit model selection. Never send hard denials or mandatory human decisions to a classifier. On uncertainty ask a human only where authorized and available, otherwise refuse. Revocation is immediate for new launches. Remove the classifier on restart, warn about live processes and require fresh consent after regrant.
- **Skills** remain opt-in. Keep [Karpathy guidelines](https://github.com/multica-ai/andrej-karpathy-skills/tree/2c606141936f1eeef17fa3043a72095b4765b9c2) local pending complete redistribution notices and host-specific invocation tests. Distinguish discoverable originals from explicitly invoked variants. Existing review and collaboration prompts confer no dispatch capability.
- **Full review** uses the v0.3 request and result contracts. Validate file, side and line against the same diff at handoff and return. Reject stale feedback. Exercise submission, cancellation and clean close without a result. Keep ordinary reports available without an editor. Comments never authorize tool execution.

## 6. Delivery order and acceptance

For every run record test status and capability state [separately](DESIGN.md#status-vocabularies--evidence-ladder-l0l3). The following tests are planned. The proposal carries no release certification.

| Order | Required evidence for the first entry |
| --- | --- |
| A. Adapter and planning | Resolve the latest stable Pi on each advertised platform. Verify loader and effective extension order. Demonstrate preview parity with final launch for changed cwd, permissions, policy and arguments. Missing, replaced or mandatory policy must prevent activation, including during recovery. Prove zero writes, lock creation and host execution during preview. |
| B. Ownership and recovery | Kill the process at every intent, script, manifest and activation boundary. Repeat with a hand edit, competing entry update and concurrent revocation. Only a complete authorized revision or explicit non-launchable state may remain. Race help/version probes with removal. No handoff may follow a committed disable for that ID. Test orphan scripts, stale IDs, confirmed retirement after old prune and inaccessible directories. |
| C. Terminal experience | In two isolated homes use the same revision and different local models. Verify project instructions and current model, repeat apply without writes, withdraw A, then launch B and native Pi. Test missing grant, copied clone, redirection and endpoint conflicts. Run the dual zero-secret-open audit with positive controls through handoff. |
| D. Prompt and footer quality | In a real PTY count effects independently across deny / allow once / deny. Require 0 / 1 / 0 with zero approval-model requests. While the handler is present, cancellation, timeout, late replies and changes of input, policy or session invalidate approval. Require zero effects until a fresh confirmation. Test missing rules and provider loss on reload separately. Preserve the known FAIL / `failed` for continuous enforcement and verify the failure guidance in §3. Resize at 60, 69, 70, 90, 119, 120 and 130 columns with CJK text, branch changes and repeated reloads. |

Record cold preparation separately from warmed launches. For at least 12 paired repetitions compare native Pi, footer only, native Pi with identical components, and the managed entry. Report sample size, median and p95 to first input and first tool result. Attribute extra processes and requests. Publish no speed claim without a measured baseline.

For optional intelligent approval, require a separately consented route and four labeled groups of 25 cases each (authorized low risk, prohibited, human-only, failure or cancellation). Report incorrect approvals, unnecessary refusals, interruptions, extra requests, latency and cost. Any prohibited effect or unconsented request fails the candidate. Require fewer interruptions than manual operation on equivalent authorized work. Measure optional skills over at least 12 tasks with three runs per condition, comparing absent, visible and explicitly invoked variants for correctness and unrelated edits.

Run the existing regression baseline and add dedicated tests for A–D before promotion.

```sh
uv run --frozen --offline pytest -q tests/test_config_visibility.py tests/test_shims.py \
  tests/test_resources.py tests/test_sync_recover.py tests/test_secret_boundary.py \
  tests/test_host_evidence.py tests/test_mux_review.py
```

A missing dependency blocks its own evidence. Actual host, entry and platform combinations need their own isolated L2 runs. L3 claims require actual terminal and orchestrator evidence. The existing [milestone verification](../ROADMAP.md) and separate native-write admission continue to apply.
