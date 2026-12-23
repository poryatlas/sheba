# Preset CLI contract

Proposed for [spec 004](../spec.md). All examples describe the planned CLI. Preserve [existing commands and semantic exits](../../../docs/DESIGN.md#71-observation-contract-sheba-check--sheba-doctor--semantic-exit-codes).

## Public commands

```text
sheba preset apply NAME [--revision ID] [--instance ID] [--source DIR]
    [--cwd DIR] [--approval manual|smart] [--review-model ID]
    [--dry-run | --accept-plan DIGEST] [--json]
sheba preset remove NAME [--dry-run | --accept-plan DIGEST] [--json]
sheba preset recover NAME [--dry-run | --accept-plan DIGEST] [--json]
sheba check  --preset NAME [--cwd DIR] [--entry LABEL] [--evidence -] [--json]
sheba doctor --preset NAME [--cwd DIR] [--entry LABEL] [--evidence -] [--json]
```

- `NAME` is a catalog ID. Initially offer `pi-lite` revision 1. Recognize `dsh-lite` and incompatible requested modes in preview to explain missing qualification. An unsupported candidate cannot produce a launcher. No aliases, arbitrary recipes, online installer, shell edits, implicit grants or implicit upgrades.
- Resolve the current directory unless `--cwd` is specified. Retain existing `-C` for diagnostics. Removal and recovery address the whole installation and reject `--cwd`. For recovery into use, revalidate the original [pending context](../data-model.md#entry-and-plan). The directory that invokes recovery cannot supply a replacement grant. Withdrawal for one worktree uses `apply NAME --cwd DIR --approval manual`. No profile-tier change alters approval policy.
- Use the existing ID grammar and reject duplicate singleton options, abbreviations, unknown flags, missing values, invalid names, conflicting selectors and mixed `--preset` with `--host`, `--model` or `--profile`. Public previews and diagnostics evaluate the selected directory with the default interactive invocation and no extra host arguments. They do not predict arbitrary caller arguments. Exercise argument parity through the shared planner's contract tests, passing the same candidate vector to planning and launch under identical inputs. `--entry` only labels evidence. It cannot select a different launch topology or establish readiness. Static completion advertises only public commands and options, with no discovery or file reads.
- On first use choose the packaged manual revision and the sole compatible configured instance, or require `--instance`. Resolve supplied local `--source` against its release manifest. Reuse a verified object if present. An ambiguous or missing input yields one safe next action. Subsequent omitted flags preserve the current valid selection. An incompatible or stale choice blocks until addressed explicitly.
- A new or changed smart enrollment requires explicit `--approval smart --review-model ID`, its own qualified revision and local interactive consent. Reject a reviewer with absent or manual mode. Show all worktrees affected by installation-wide changes. A return to manual must withdraw consent even when the reviewer, grant or policy is gone. A change that also needs an upgrade is a separate operation if it could prevent withdrawal.
- `recover` is scoped to one recorded interruption. Without pending work report unchanged. Use confirmed `remove` to retire a lost launcher or claim without a transaction. Preserve legacy `sheba recover`, `sync` and `export-bin` behavior outside the reserved directory.

## Preview and acceptance

1. Read a pinned, redacted snapshot with no host, component, network request, lock creation or disk write. Compute a plan using the same directory and constraints as launch. Unknown dynamic facts remain unknown. Distinguish a missing installation prerequisite from a working-directory denial. A public installation may be prepared while the working directory lacks a private grant. Never materialize the private selection or start it in that directory.
2. Show operation, name, revision, source and absolute paths, host version and platform, selected instance and separate login implications, coding model and origin, components and byte sizes, policy and coverage, discovery changes, changed selections, remaining resources, affected worktrees, conflicts, proposed writes, disposition of old sessions, uncertainty and one next action. Redact hidden IDs and unsafe paths. Show any Machine continuity witness that a smart enrollment will create or change, including the consequences of losing proof after an external Machine replacement. Display a usable absolute launcher path only after verifying ownership, or label it proposed. Warn when the directory is outside PATH or another executable wins, including after removal.
3. A human can establish a missing instance policy separately after disclosure of the reload limitation. Keep that choice provisional and include it in the plan shown for final installation confirmation. Create the record exclusively under lock after acceptance only if still absent. Recheck its identity before activation. For automation, policy must already exist where activation is required. Permit withdrawal despite missing policy. Never collect decisions during dry run.
4. Interactive apply, remove and recover include a preview and require affirmative confirmation for changes. Use an interactive terminal for questions. Decline, EOF or absent consent makes no changes. A true no-op requires no confirmation and preserves bytes and modification times. `--json` selects noninteractive output. An automated mutation requires the exact actionable preview digest and cannot establish policy or new review consent. Reject a supplied stale digest before treating a repeat as unchanged. Use interactive text mode for new disclosure.
5. Recompute the [effective inputs](../data-model.md#entry-and-plan) under the [applicable locks](../data-model.md#grant-continuity) before publication. Changed plans return 4 with a fresh preview action. The current entry change ID survives retirement, so an old preview cannot span an install and removal cycle. Never prompt under lock. Recovery requires a fresh decision for a change. Only recovery into use revalidates the original activation authorization. After disablement, finish only the recorded cleanup, checking ownership before any deletion even if the project, reviewer, grant or policy is gone. A committed withdrawal cannot be undone.

## Structured results

Use one UTF-8 JSON object and a trailing newline on stdout for a public JSON response. Preserve the existing redacted error envelope. Never print secret values, private addresses, raw requests or session history. Keep interactive prompts off JSON stdout. A display-redacted command must identify the required local substitution without replaying hidden text.

Mutation result fields are `schema_version` (1), `operation`, `name`, `status`, `can_apply` (boolean), `plan_digest` (64 hex digits or null), `preset`, `changes`, `blockers` and `next_action` (string or null). Status is `preview | applied | removed | recovered | unchanged | blocked`. Each change has `action`, `target` and redacted `summary`. Use a non-null digest only on an actionable preview. A digest is never sufficient to grant consent. A readable preview can return 0 with blockers. In a dry run `can_apply` describes eligibility for the proposed change under existing decisions. Return false and a null digest if a new policy decision or disclosure consent is required, with a next action for interactive setup. For a successful no-op return `status=unchanged`, `can_apply=true`, an empty change list and a null digest. No acceptance is needed. A launch blocker alone does not prevent a public preparation, withdrawal or disablement. Show cleanup conflicts separately from an actionable disablement. After committed disablement with unresolved ownership, report the disabled state, preserve disputed content and return 4.

Preset diagnostics extend [check v1](../../../src/sheba/cli.py) with one `preset` object. Retain `schema_version`, `host`, `profile`, `entry`, `effective_cwd`, `declared`, `resources`, `on_disk`, `shim`, `runtime_observed`, `blockers` and `next_action` with existing types. Report this entry's launcher in `shim`. Retain drift, policy, footprint and resource evidence semantics. Calls without `--preset` retain the original schema. Skip live host probes on the new read-only path. Recheck actual launch inputs on invocation.

| Preset field | Value |
| --- | --- |
| `id`, `revision`, `instance`, `approval` | Requested entry, resolved IDs and `manual` or `smart`. Unknown selections are null. |
| `activation`, `launcher`, `launch` | `absent / preparing / active / disabled / unknown`, `absent / verified / conflict / unknown`, `ready / blocked / unverified`. Ready describes static preflight only. |
| `pending`, `path` | Pending operation kind or null and the safe absolute launcher path or null. |
| `policy` | `requirement`, `source` and `valid`. Show the operator-owned path when safe. |
| `components` | Ordered array of visible role, version, byte size, source, selected path and verification status. |
| `consent` | `state` in `none / valid / stale / unknown`, redacted `worktree`, permitted `categories`, `fallback` and limits. Never include proof IDs or consent text. |
| `reviewer` | Separate `requested` and `observed` safe IDs or null, and `status` using existing capability states. |

Illustrative check excerpt after installing into a directory lacking a grant.

```json
{
  "schema_version": 1,
  "host": "pi",
  "entry": "pi-lite",
  "preset": {
    "id": "pi-lite",
    "revision": "1",
    "instance": "work",
    "approval": "manual",
    "activation": "active",
    "launcher": "verified",
    "launch": "blocked",
    "reviewer": {"requested": null, "observed": null, "status": "unverified"}
  },
  "runtime_observed": {"status": "unverified", "evidence_received": false},
  "blockers": ["grant_required:model:work"],
  "next_action": "Verify the work model grant and rerun sheba check --preset pi-lite --cwd /work/project --json."
}
```

The v1 evidence reader accepts coding and resource observations only. Keep its closed schema. A matching coding session cannot populate an observed reviewer. Until a separately verified public observation exists, leave that value null and status `unverified`. Live events are governed by the [approval contract](approval.md).

## Exit behavior

| Exit | Meaning |
| --- | --- |
| 0 | Readable report including observed drift or blockers, completed operation, unchanged state, or successful withdrawal with a separately reported launch blocker. |
| 1 | Reserved. |
| 2 | CLI, schema, permission mode of configuration files, duplicate names, forbidden selectors, invalid source structure, recursion or endpoint-lock rejection. |
| 3 | Missing required binding, profile, component reference or environment reference. |
| 4 | Policy or grant denial, incompatible approval choice, incomplete confirmation, changed plan, unsafe or altered component, ownership conflict, unresolved operation, busy lock or unverified isolation. |
| 5 | Missing or incompatible host or no admitted native release. |
| 6 | I/O failure. Never imply that a committed withdrawal was undone by a later error. |

Readability failures use the actual nonzero code. A successfully handed-off command returns native behavior. [Launch and ownership](launch.md) defines the private entry and metadata probes.
