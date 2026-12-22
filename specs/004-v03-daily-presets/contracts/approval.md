# Manual and smart approval contract

Applies at runtime only to a qualified combination. See [consent records](../data-model.md#consent-decisions-and-evidence) and [the proposed host choices](../../../docs/daily-presets.md#host-decisions). Sheba prepares a launch. The host and admitted extensions own each subsequent operation.

## Admission and consent

- Both modes require a matching, current `assistance-ok` decision for that host instance. Unknown, invalid or mandatory policy blocks use. For each host, revision, component set and terminal entry, pass the applicable manual baseline before testing its smart variant. Never transfer results between hosts or revisions.
- Manual is the initial mode. No classifier, reviewer registration or extra payload logging. Preserve native prohibitions. Outside Git or without a selection, apply ordinary manual checks. A recorded stale selection blocks the affected launch.
- An explicit smart request selects exactly one local model binding and verified route. Reject raw endpoints, implicit use of the coding model, project overrides and silent substitutions. Show both routes by safe ID, worktree, recipient, eligible actions, data categories, log policy, per-action deadline, per-turn ceiling, possible costs and fallback before separate interactive consent. No requests during preparation, diagnostics, discovery, startup or probes.
- Consent is effective from the next launch until withdrawn or invalidated. Check the committed scope at handoff. Check the action against that snapshot again before each send, including after project, session, instructions, model or policy changes. No automatic renewal. If a live change exceeds scope, stop the affected path before sending.
- Limit disclosure to the approved subset of the current instruction, eligible argument fields, paths and guidance excerpts. Exclude credentials, private addresses, human diff comments, unbounded file reads, raw history and unrelated output. If safe extraction cannot be proven, withhold that action. If none qualify, keep smart mode unavailable.
- Returning to manual retires the worktree reference before cleanup. New processes must have zero approval-model calls and no reviewer registration. Preserve siblings, coding model and native permissions. Explain that earlier processes retain their old scope until stopped. Cancel pending work, exit and relaunch. A file change or reload cannot certify live withdrawal.

## Pi Lite revision 1

`manual` selects an adaptive footer and [Guardrails 0.24.2](https://registry.npmjs.org/@aliou/pi-guardrails/0.24.2) on the pinned Linux x86_64 Pi 1.10.0 standalone. Use the built-in defaults and ordered local entrypoints in the [launch contract](launch.md#pi-terminal-acceptance). Ordinary coding proceeds without per-write approval. Selected existing sensitive files are denied for covered tools. Recognized risky shell commands can be refused, allowed once or allowed for the current session. Without a UI, commands requiring confirmation are blocked. Count effects independently of prompts.

An identical command can reuse an explicit session allowance. Reloading configuration can clear that allowance, and extension reload can remove protection. Disclose both before activation. Clear stale footer status on observed lifecycle changes and advise restarting when readiness is unknown. Shell extraction, symlink resolution, helper availability and Pi's native previews limit coverage. Mandatory policy blocks activation, recovery into use and ordinary launch.

## Decision order

This decision order applies to smart candidates and their independent manual baselines. Evaluate before disclosing any data. A mandatory denial always wins. A human-only action never enters a classifier. The native baseline must be capable of expressing every required prohibition or human-only rule in scope.

| Condition | Reviewer calls | Outcome |
| --- | --- | --- |
| Native prohibition or explicit user refusal | 0 | Refuse with zero effects. |
| Mandatory human action, unknown tool, uncertain target or incomplete intent | 0 | Require one actual human confirmation or refuse. Publication, destructive changes and privilege changes are human-only at minimum. If native rules cannot keep them on this path or deny them, withhold the combination. |
| Ordinary action already permitted within the declared baseline | 0 | Preserve native behavior. Record no model approval. |
| Pending action in manual mode or outside the smart allowance | 0 | Ask once on a working human channel or refuse. |
| Pending, confirmed low-risk action within current instructions and allowance | At most 1 | Send only approved facts to the verified route within the remaining budget. |
| Affirmative, explicit low-risk answer | No further call | Recheck and consume once. High, missing or ambiguous risk never authorizes automatic execution. |
| Refusal or cancellation | No further call | End the request. No human override, second opinion or delayed execution on that request. |
| Defer, failure, malformed response, timeout or exhausted budget | No retry | Invalidate any outstanding answer. Ask once only if the agreed fallback permits it and a functioning human channel exists. Otherwise deny. |

Use a finite, declared deadline and a positive integer per-turn ceiling in the manifest. Count attempts including failures. The proposed test fixture uses one request per action, three per turn and 15 seconds per request. These are test values, never implicit user consent. Failure of the approval framework itself removes the human fallback.

Immediately before execution match the request ID, session, tool, exact arguments, final target, directory, policy and current intent. Treat changes as new requests, discard expired or duplicate answers and ensure the old action has zero effects. Apply the same binding to human decisions. For queued or parallel operations bind each approval separately through execution. If a host cannot verify this for an action, exclude that action from automatic approval. Failure of the manual baseline blocks promotion of the combination.

## Host constraints

**Pi revision 2** — The smart candidate requires a separate manual baseline. The historical gotgenes trials remain experimental and documented in the [observations](../../../docs/daily-presets.md#pi-standalone-follow-up-on-2026-12-20).

For a smart candidate, evaluate `pi-permission-classifier` in `llm` mode with a single explicit registration. Do not route all `ask` cases through it. Require separation of human-only requests before classification. Test clipped, missing, revoked and queued instructions, inherited routes, live model changes, duplicate handler registration, project overrides and later argument changes. A subsequent manual launch must exclude the classifier and both registered name variants. No automatic-approval shortcut.

**DSH** — First verify a stable unmodified native terminal, isolated profile, exact Core and TUI combination and `workspace-write + ask` for human exceptions, including resume. Before admitting manual mode, prove the native baseline requires human confirmation or refuses publication, destructive changes and privilege changes, including within the workspace. This rule takes priority over ordinary workspace permissions. Other permitted workspace operations remain ordinary. Evaluate Perry solely for eligible pending approvals, with `guardAutoAllowed` off, no verdict reuse, one explicit confined reviewer, no inherited fallback, no fail-open option and a working human responder. Require an explicit low risk level at decision time. Verify no out-of-scope reads or requests. Cancellation, timeout, in-session OFF and unload must invalidate the decision and stop associated work. Cancellation ends only that request. In-session OFF must also prevent further review calls in that session across turns, cold restart and resume until the user explicitly re-enables review within current authority. A fresh unrelated session still uses its worktree selection. Use the manual switch for worktree-wide withdrawal. Recheck saved permissions on every restoration. Exclude unrestricted experimental Auto and overlapping providers. Web, headless, ACP and T3 are separate entry types.

## Observable outcomes

Expose configured, registered, actually consulted, waiting for human, denied, stale and unknown states from public events. Preserve unknowns and distinguish requested and observed reviewer IDs. No payloads or session-file reads. Separate coding and reviewing counts, latency and cost. A footer or successful final response cannot prove an individual decision.

For each candidate, compare matched manual and smart runs across [the four groups](../quickstart.md#smart-approval-trials). Reject any unauthorized effect, wrong recipient, disclosure outside consent, wider permission or false assurance. Require the SC-008 comparison on equivalent completed work, including separate real-reviewer measurements. A failed smart candidate leaves an independently qualified manual entry available.
