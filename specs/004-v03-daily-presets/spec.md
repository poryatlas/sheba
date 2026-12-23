# Feature Specification: Sheba v0.3 Daily Presets and Smart Approval

**Feature Branch**: `docs/v03-daily-presets`

**Created**: 2026-12-19

**Status**: Draft

**Input**: Specify the complete [v0.3 supplement](../../docs/daily-presets.md) as one feature with staged acceptance. Prepare a familiar daily environment on each machine, deliver Pi with an adaptive footer and practical Guardrails first, and qualify optional smart approval independently for Pi and DSH.

## User Scenarios & Testing *(mandatory)*

A developer wants the same short command on two machines without sharing accounts, work permissions or private settings. A *recipe* describes the portable choices. An *entry* is the command prepared from that recipe on one machine. A *worktree* is one working directory of a repository. Two worktrees can share repository permissions while keeping separate decisions about sending data to an approval model.

P1 covers preparation, recovery, daily Pi use and practical Guardrails. P2 qualifies smart approval separately for Pi and DSH, each against its own manual baseline. P3 defines when additional experiences may be offered. A blocked smart combination leaves a qualified manual entry available. Pi Lite r1 pins Pi 1.10.0 standalone for Linux x86_64. Other candidates use the latest stable host for their platform at qualification time.

### User Story 1 - Prepare a daily entry on two machines (Priority: P1)

I want to see what will change, prepare `pi-lite` once per machine and keep using my personal and work models in their respective environments.

**Why this priority**: A shared recipe saves setup work only if machine-specific choices and existing tools survive.

**Independent Test**: Start with two prepared machines using different host locations and models. Preview the same recipe revision on both, decline once, apply on each, repeat and compare the original environments. For the pinned Pi Lite r1 admission, two independent HOME/XDG environments with an installed production wheel on one physical machine suffice. A separate physical machine is optional follow-up verification.

**Acceptance Scenarios**:

1. **Given** a missing local component or ambiguous instance, **When** I preview setup, **Then** I see the missing choice, what would be installed and one safe next action without any change or network request.
2. **Given** the required components and local policy, **When** I confirm the plan on both machines, **Then** the same entry selects each machine's intended model and project instructions, with no transfer of credentials, grants or review consent.
3. **Given** a matching installation, **When** I repeat preparation without new choices, **Then** my selection stays unchanged and nothing is downloaded or rewritten.
4. **Given** a different command of the same name earlier in my search path, **When** preparation finishes, **Then** I see the conflict and the exact command I can safely run. My shell settings remain untouched.

---

### User Story 2 - Work in Pi with visible status and practical guardrails (Priority: P1)

I want to see the active model and remaining context while I work, and get help avoiding accidental access to selected sensitive files and risky shell commands.

**Why this priority**: Daily use must stay lightweight and make the limits of assistance visible.

**Independent Test**: In an interactive terminal, resize the window, change branches, edit an ordinary file and exercise the shell gate with an inert risky-command fixture. Count tool effects separately from prompts and record behavior after reload.

**Acceptance Scenarios**:

1. **Given** a ready manual entry, **When** I start work, **Then** I see the current model, effort, activity and context pressure. Resizing preserves readable text and gives waiting or uncertain approval state priority.
2. **Given** a recognized risky shell command, **When** I refuse, allow once and refuse again, **Then** only the middle request runs, exactly once. No approval model is contacted.
3. **Given** a machine requiring continuous enforcement or lacking a valid local policy decision, **When** I try to activate, recover into use or launch either proposed approval mode, **Then** Sheba blocks it and explains the unmet requirement.
4. **Given** previously working prompts, **When** reload or session replacement removes evidence of readiness, **Then** the old ready indication disappears and I receive restart guidance. The entry discloses the reload caveat before activation.
5. **Given** a running entry, **When** I edit an ordinary file, **Then** the edit proceeds without per-write approval. Covered attempts against selected existing sensitive files are denied. Explicit session allowance may remember an identical gated command until reload or session end.

---

### User Story 3 - Change or retire one entry safely (Priority: P1)

I want to update a recipe, recover an interrupted operation or remove one entry without disturbing native tools, other entries or my work.

**Why this priority**: Developers need a dependable way back before adopting a daily command.

**Independent Test**: Interrupt first installation, replacement and removal before and after each visible change. Include a hand-edited launcher, an unrelated update and a concurrent withdrawal of access.

**Acceptance Scenarios**:

1. **Given** a partially installed or disabled entry, **When** I invoke it normally or request help or version information, **Then** it cannot start the host. A previous valid revision remains usable during an unfinished upgrade.
2. **Given** an interrupted operation, **When** I request recovery, **Then** I get a complete authorized revision or a clear non-launchable state. An intervening edit, permission withdrawal or unrelated update survives.
3. **Given** a modified launcher or missing ownership evidence, **When** I remove it, **Then** the installation becomes inactive first. Unrecognized content is preserved and I see the exact conflict and how to finish retirement.
4. **Given** two independent installations, **When** I remove one twice and reinstall it, **Then** the other machine and both native environments still work. The previous launcher and prior review permissions cannot reactivate.

---

### User Story 4 - Choose who may review actions in one worktree (Priority: P2)

I want to delegate some decisions in a personal project while keeping work projects on manual approval, even when both use the same daily command.

**Why this priority**: Sending instructions and proposed actions to a reviewer requires a decision separate from installing software or granting repository access.

**Independent Test**: Use two linked worktrees and a copied repository. Enable smart approval in just one worktree, start both modes concurrently, then withdraw access and restore an equivalent grant. Observe the actual recipients of synthetic requests.

**Acceptance Scenarios**:

1. **Given** a compatible entry and a valid grant, **When** I select smart mode, **Then** I must choose a reviewer, see its scope, data, costs, limits and fallback, and separately consent before any review request.
2. **Given** consent in one worktree, **When** I run the same entry in a sibling, **Then** it stays manual unless separately enrolled. A copied identity or changed final directory cannot borrow the original permission.
3. **Given** a changed reviewer, service, rule set, installation or grant, **When** I launch with the old smart selection, **Then** the launch stops with guidance to consent again or return to manual. Recreating the same grant after revocation does not revive consent.
4. **Given** a running smart session, **When** I switch its worktree to manual with the reviewer unavailable, **Then** review permission is withdrawn for future launches, siblings are unaffected and I am told to stop the older session. A new manual session sends no approval requests.
5. **Given** a grant with existing review consent, **When** I revoke access and retiring that consent fails, **Then** I can still revoke the grant. Smart launches stop and a new grant is blocked until the old consent is permanently invalidated. Re-enabling review requires fresh consent.

---

### User Story 5 - Reduce interruptions in Pi without widening authority (Priority: P2)

I want routine, explicitly authorized requests reviewed automatically while sensitive actions and uncertain intent stay under my control.

**Why this priority**: Fewer prompts are valuable only if the same work is completed within my instructions.

**Independent Test**: Compare equivalent manual and smart Pi tasks. Change “explain only” to “fix and test” for the same proposed edit. Repeat with missing instructions, a changed reviewer and a late response.

**Acceptance Scenarios**:

1. **Given** a pending low-risk action covered by my current instruction, **When** the selected reviewer approves it, **Then** only that unchanged action runs once. Repeating it requires a new decision.
2. **Given** a prohibited or human-only action, **When** Pi would ordinarily ask for approval, **Then** no review data is sent. A prohibition ends the request. A human-only action requires my explicit decision or is refused.
3. **Given** missing, shortened or queued instructions, a changed destination or a changed target, **When** the action is evaluated, **Then** no approval is inferred from incomplete intent and no earlier decision authorizes the changed request.
4. **Given** an unavailable reviewer, **When** an eligible request times out, **Then** only a permitted, working manual channel can take over once. Cancellation ends the request and later replies have no effect.
5. **Given** a new Pi revision without its own verified manual baseline, **When** I select smart approval, **Then** I see the missing qualification and my previously qualified manual entry stays available.

---

### User Story 6 - Keep DSH workspace limits during review (Priority: P2)

I want DSH to ask for help only with eligible pending requests while keeping ordinary workspace access and the native human approval path intact.

**Why this priority**: DSH has its own permission behavior and needs a separate manual baseline before smart review can be offered.

**Independent Test**: Preview `dsh-lite` with an unsupported host. On a qualified installation, compare normal workspace work with a pending one-time request in manual and smart modes. Disable review during a request and resume the session.

**Acceptance Scenarios**:

1. **Given** only a prerelease, a wrapper or unverified isolation, **When** I request the DSH entry, **Then** I receive a specific blocker and no launcher or substitute host.
2. **Given** a verified manual baseline, **When** an ordinary operation already permitted inside the workspace runs in either mode, **Then** it runs once without a review request and its access boundary stays unchanged.
3. **Given** a pending operation, **When** risk is missing, the reviewer cannot be confined to approved information or the actual model differs, **Then** no automatic execution occurs. An unverifiable destination receives no data.
4. **Given** an in-flight review, **When** I cancel it or turn review off inside the session, **Then** a delayed decision cannot execute it. Cancellation ends that request. After OFF the same session stays off through new turns, cold restart and resume until explicitly re-enabled. Access never widens.

---

### User Story 7 - Know which additional experiences are ready (Priority: P3)

I want to compare a clean environment with daily and review options and know which combinations have been demonstrated for my host.

**Why this priority**: Additional names are useful only when they offer a verified benefit and preserve current work.

**Independent Test**: Compare a fresh task with a resumed task after withdrawing an optional skill. Try returning a comment after its original change has moved. Check each additional entry independently, using the actual environment in which it will be offered.

**Acceptance Scenarios**:

1. **Given** a clean comparison, **When** project or host resources remain, **Then** I see their origin or an explicit unknown. Changing tiers leaves permission limits unchanged.
2. **Given** a candidate host or orchestrated session with only terminal evidence, **When** I inspect availability, **Then** I see which entry and version were actually tested and what remains unverified.
3. **Given** an optional skill removed from new work, **When** I resume a task that previously used it, **Then** I am warned that old context may still be sent and can start a new task without it.
4. **Given** a full review of an exact change, **When** I submit feedback, **Then** it reaches the matching file, side and line only while the change still matches. Cancellation or closing without feedback grants no permission to act.
5. **Given** two Codex processes sharing an instance, **When** I withdraw a public skill from one and start a new task there before refreshing the list, **Then** that copy is absent from the new task. The other process keeps its choices. After two restarts I can resume my work with the same preferences.
6. **Given** an AGY terminal and a separate orchestrated entry with same-name skills, **When** I try each, **Then** I can verify its working directory, authentication readiness, actual skill source and approval behavior separately. Missing evidence leaves that entry unverified.
7. **Given** an actual T3 session, **When** I start work, replace the session, cancel an action and resume, **Then** each successful action requiring my decision receives it exactly once. A cancelled action has no effect.
8. **Given** an optional skill, **When** I compare it absent, visible and explicitly requested, **Then** I can tell which copy was available and whether it was actually used. A description of collaboration supplies no evidence of another agent doing work.

### Edge Cases

- **A different destination wins at launch.** Re-evaluate the actual directory, selected model, components and restrictions. A previous successful preview cannot authorize a changed launch.
- **Preparation and removal overlap.** A completed withdrawal wins over an old plan, including a simultaneous request for version information. A new installation has a distinct identity.
- **An older installation tool removed the launcher.** Confirm retirement if both the file and ownership claim are gone. Retire only a proven leftover claim. Preserve a conflicting file for the owner to reconcile.
- **A registered directory becomes inaccessible.** Explain any resulting launch block and how to restore access. Users must still be able to withdraw grants.
- **A new component changes what the reviewer sees.** Withhold smart mode for affected actions until data limits, recipient and final target can be verified. If no useful action qualifies, leave the mode unavailable.
- **No human can answer.** An unanswered request never authorizes execution. Losing the entire approval mechanism also removes the human fallback.

## Requirements *(mandatory)*

### Functional Requirements

#### Prepare and inspect an entry (P1)

- **FR-001**: Users MUST be able to select a named, versioned recipe on two machines while keeping local instances, paths, models, grants and approval choices independent. Only explicit use of the entry selects its generated profile. Projects and repository overrides cannot reference that profile. A project cannot install components, grant access or select a reviewer.
- **FR-002**: First use MUST default to the packaged manual revision. Omitted choices on repeat preparation MUST preserve existing valid selections. Reject conflicting names or selectors before making changes. A change affecting other worktrees MUST identify those affected before confirmation.
- **FR-003**: Users MUST be able to preview preparation, removal and recovery. Preparation and readiness checks use the current or explicitly selected directory. Removal and recovery address one entire installation. Recovery into use must revalidate the original preparation context independently of the caller's directory. Previews and readiness checks MUST create no files or locks, launch no host or component and make no network or approval requests.
- **FR-004**: Preview MUST identify the host, revision, instance, model source, components, versions, sizes, locations, changes to resource discovery, potential separate login, limits, conflicts and one safe next action when blocked. Distinguish what can be prepared from what can launch in this directory.
- **FR-005**: A change MUST require acceptance of the exact current plan. Interactive preparation includes the preview. Declining makes no changes. Automated changes require a matching actionable preview. Activation also requires an existing valid local policy. Withdrawal, disablement and non-activating cleanup must remain possible without that policy. Changed inputs require a new decision. Repeating an unchanged operation MUST leave files and timestamps untouched.
- **FR-006**: Preparation MUST verify local components and dependencies against the approved revision and platform, preserve license notices and reject unexpected, altered, incompatible or unsafe content. Users MUST be able to prepare again offline from verified local materials with empty caches. No implicit downloads, install scripts, account copying, shell edits or native setting changes are permitted.
- **FR-007**: Users MUST receive the exact usable launch path and guidance when another command would win before or after removal. The entry MUST affect only its own selection. Existing hand-written choices, other entries and ordinary host commands MUST remain available subject to their original restrictions.
- **FR-008**: Both check and doctor MUST distinguish requested choices, installed state, launch blockers and observed behavior for the selected entry. Preserve existing human-readable and machine-readable results, failure meanings and read-only drift reporting. Unknown facts, including costs, MUST remain visibly unknown.

#### Use Pi with interactive Guardrails (P1)

- **FR-009**: For both modes on each host, the local operator MUST separately declare whether assistance is acceptable for that instance. Block activation, recovery into use and ordinary launch if policy is missing, invalid, mismatched or requires continuous enforcement. Show the current decision and its source. Installation confirmation cannot supply it. Withdrawal remains available.
- **FR-010**: Each ordinary launch MUST validate the final directory, repository identity, arguments, trusted host, selected model, service restrictions, permissions and every selected component. Block copied grants, unsupported resources and unapproved overrides. Never weaken stricter policy, grant new access or expose unauthorized private settings.
- **FR-011**: The first `pi-lite` revision MUST support interactive terminal use with a single coding agent, an adaptive footer and `manual` only. This mode adds Guardrails 0.24.2 for selected sensitive files and risky shell commands without a classifier or approval model. Reject redirected, noninteractive or orchestrated use, conflicting profiles, added extensions and trust overrides. Preserve applicable project instructions. No automatic package discovery, additional skills, context services, collaboration or approval-model requests.
- **FR-012**: At 120 columns or more, show three rows for model, effort, provider, activity, project, branch, context, tool use, usage, estimated cost and elapsed time where available. Use two rows at 70–119 and one below 70. Prioritize waiting or uncertain approval, model, effort, activity and context pressure. Preserve wide characters, normal input and default fonts. Avoid additional polling, background commands and duplicate updates on reload.
- **FR-013**: Pi Lite revision 1 MUST use the pinned Guardrails defaults. Ordinary coding proceeds without per-write approval. Covered operations on selected existing sensitive files are denied. Recognized risky shell commands require human confirmation unless explicitly allowed for the session. Commands requiring confirmation are blocked without an interactive UI.
- **FR-014**: Missing or changed required components and unexpected Guardrails configuration overrides MUST block ordinary startup. Treat runtime Guardrails as assistance only. Disclose session allowances and possible loss after reload before activation, clear stale status when observed and advise restarting on uncertainty.

#### Own, change and recover one entry (P1)

- **FR-015**: Every launch, including help and version inquiries, MUST retain a valid active installation, verified launcher ownership and a trusted host until the host takes over. Preserve the restricted, project-independent behavior of valid inquiries. Ordinary launches also require current authorization through handoff. Serialize grant-dependent preset handoffs in either mode with cooperating grant changes across state roots sharing the Machine file. Refuse affected handoffs if this cannot be guaranteed. No handoff for an installation may follow its committed disablement.
- **FR-016**: Initial preparation MUST expose no usable partial entry. An upgrade MUST retain the last authorized selection until the new one is complete. Reverting a recipe MUST respect current restrictions. Bulk operations MUST protect the reserved entries, including alternate paths to them.
- **FR-017**: Removal MUST disable the installation and its review selections first. Delete only the exact unchanged launcher proven to belong to that installation. Preserve hand edits, foreign files, shared or potentially active components, native preferences and historical work. A second removal is safe. Reinstallation cannot reuse past authority.
- **FR-018**: Recovery MUST address only the recorded interrupted operation and preserve concurrent unrelated changes. Finishing a committed disablement requires current ownership proof for any deletion and no project authorization. Complete only a still-authorized change, restore a verified usable prior selection or remain inactive with explicit guidance. Never recover a withdrawn grant, missing policy decision, retired consent or private resource. Existing native recovery retains its own scope.
- **FR-019**: All stages MUST respect the [existing confidentiality and local ownership boundaries](../../docs/DESIGN.md#72-threat-model-safe-local-io--secret-boundaries). Sheba MUST never open native credential or session files for reading through handoff. Keep secrets, private addresses, review text and raw tool inputs out of preset records, diagnostics and logs. Only the [protected human review channel](../../docs/DESIGN.md#52-neovim-ai-diff-review-plugin-interface-reviewbridge-v1) may carry submitted comments. Smart requests must exclude those comments, secrets and private addresses and may include only approved details of the proposed action.

#### Consent and smart decisions (P2, independent for each host)

- **FR-020**: Each smart candidate MUST first pass the applicable manual baseline for its host, revision and entry under FR-009. Require a verified repository grant and one explicitly selected reviewer. Default to manual outside Git and in worktrees with no selection. Reject a reviewer specified without smart mode, implicit use of the coding model, automatic revision changes, substitute services and project-controlled routing.
- **FR-021**: Before enabling or changing disclosure, obtain separate local interactive consent. Show safe names for both destinations, eligible actions, data categories, logging, deadlines, per-turn limits, fallback, costs or uncertainty and duration. Consent applies from the next launch until withdrawn or invalidated. Automation, installation, project trust and wildcard grants cannot confer it. Preparation, checks, discovery, startup and metadata inquiries MUST send zero reviewer requests.
- **FR-022**: Consent MUST match the installation, host, revision, instance, policy, actual worktree and clone, current grant, components, rules, reviewer, destination, permitted data, limits and fallback. Start manual and smart worktrees concurrently without cross-use. A stale smart selection MUST block that launch pending a fresh choice.
- **FR-023**: Managed grant changes, revocations and external changes reconciled by sync MUST permanently invalidate affected consents, including after interruption and recreation of identical grant details. For external edits, reconciliation takes effect at the [first durable invalidation](data-model.md#grant-continuity). A read alone cannot establish it. If invalidation fails, still allow revocation, block smart launches without a valid grant and refuse renewed access until old consent is verifiably retired. A damaged entry cannot prevent revocation. Unchanged grants preserve valid choices. Recovery cannot activate uncommitted consent.
- **FR-024**: Returning to manual MUST withdraw the selected worktree's consent even without a functioning reviewer or grant. Preserve sibling selections, the coding route and native permissions. Block subsequent launch if manual prerequisites are missing. New manual processes MUST load no reviewer. Warn that existing processes may still send requests under their earlier scope. Tell users to cancel pending work, exit and restart.
- **FR-025**: Before every disclosure the running host MUST verify that the current action, instructions, working directory, recipient, policy and available data fit the approved launch scope. Keep already permitted native actions on their ordinary path. Prohibited, human-only, unfamiliar, uncertain or incompletely authorized actions MUST cause zero reviewer requests. Publication, destructive changes and privilege changes require a human decision or refusal even if the reviewer would rate them low risk. Refuse prohibited actions. Ask a human or refuse the rest.
- **FR-026**: Only a genuinely pending low-risk request within the user's explicit current instructions may reach the reviewer. Send only approved information. Permit at most one bounded review per action with a finite deadline and explicit per-turn ceiling. No automatic retries, backup reviewers, unrestricted file access or additional payload logging.
- **FR-027**: Automatic execution MUST require an affirmative low-risk decision with complete evidence. Immediately before execution the request, session, tool, arguments, targets, current instructions, directory and policy MUST still match. One approval permits one execution. Any change, cancellation or expired decision invalidates it.
- **FR-028**: A denial or cancellation MUST end the request. An uncertain, invalid, failed, timed-out or over-budget review may pass once to an authorized, functioning human channel. Otherwise refuse. Late or duplicate replies MUST cause zero additional effects. A missing approval mechanism cannot provide human fallback.
- **FR-029**: Users MUST be able to distinguish a chosen reviewer, an available reviewer, actual participation, fallback, refusal and unknown state. Report separate coding and approval activity and costs where observed. Withhold automatic approval for any action whose information flow or final execution cannot be demonstrated. Withhold smart mode if no useful action qualifies.
- **FR-030**: Pi MUST keep mandatory human decisions separate before sending anything, including when user instructions are queued or truncated. Recheck changes made during a session or reload. Only one approved reviewer may participate. Removal of the manual approval component invalidates fallback.
- **FR-031**: DSH MUST first demonstrate a stable native terminal with workspace limits and manual approval for exceptions. Preserve that boundary in both modes, including resume. Prove the native manual baseline asks or refuses for human-only operations even inside the workspace. Exclude unrestricted access, duplicate reviewers, inherited unconfirmed models and reuse of earlier verdicts. Refuse automatic execution on missing risk. In-session cancellation, timeout, switching review off or unloading the reviewer MUST invalidate pending approval and stop further review activity for that request. After in-session OFF, new requests in that session MUST generate zero reviews across turns, cold restart and resume until explicit re-enablement within valid consent.

#### Release evidence for all stages

- **FR-032**: Pi Lite revision 1 MUST qualify only the pinned Pi 1.10.0 Linux x86_64 standalone with Guardrails 0.24.2 for manual interactive terminal use. Require native L2 PTY evidence plus independent installed-wheel lifecycles in two homes. Those homes MAY share one physical machine. Qualify other host, entry, platform and component combinations against the latest stable release at evaluation time. Record exact artifact identities, recipe, revision, mode and date. Require direct evidence for each claimed behavior. Native write permissions remain independently qualified.

#### Additional experiences (P3)

- **FR-033**: A clean comparison MUST add zero preset resources and explain what remains. A richer profile MUST never expand authority. Offer full review only after comments can return to the same change, file, side and line. Reject stale feedback, handle cancellation and closing without a result, and preserve ordinary reports when the editor is absent. Comments never authorize tool execution.
- **FR-034**: Keep Codex native guidance until an entry demonstrates added value, task and preference continuity, independent resource changes and withdrawal. Shared processes may expose only public resources. Warn that resumed work can repeat earlier content. Qualify AGY terminal and orchestrated use separately for directory control, actual resource choice, duplicate resources and approvals.
- **FR-035**: An orchestrator retains its own approval path. Verify discovery, first work, replacement, cancellation and resume in the actual environment. Count prompts, effective decisions and effects per request. Require one prompt, one effective human decision and one effect for each successful action requiring it. Exclude duplicate terminal approval paths.
- **FR-036**: Optional skills MUST require opt-in, identify the selected source and distinguish automatic discovery from explicit invocation. Distribute third-party material only with verified notices and host-specific evidence. A workflow description alone cannot establish independent execution or collaboration.

### Key Entities *(include if feature involves data)*

- **Recipe revision** — A portable choice of capabilities, compatible components and supported uses.
- **Local entry** — One named installation connecting a revision to a host instance, its local choices, current availability and any unfinished change.
- **Machine policy** — An operator's requirement for a particular instance, independent of recipe changes.
- **Repository grant and worktree** — Permission to use specified resources in a verified clone and the particular working directory where work takes place.
- **Review consent** — A revocable choice for one entry and worktree specifying who may receive which information and under what limits.
- **Approval request and decision** — One proposed action, its exact scope and the outcome applicable to that action alone.
- **Evidence** — The tested combination, scenario, observed effects, limitations and date supporting an availability claim.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A developer can prepare the same revision on two independent machines, start with one familiar command on each and identify the intended model and project. For Pi Lite r1 release acceptance, exercise the same scenario with two independently prepared HOME/XDG sets and a production wheel on one physical machine. Removing one installation leaves the other and both original environments usable. A second physical-machine trial is optional.
- **SC-002**: All previews, declined changes and unchanged repeats preserve existing files and modification times. Previews and readiness checks make zero network requests, create zero files or locks and start zero host processes. Reinstallation succeeds offline from verified materials with empty caches. Two independent observations with positive controls show that Sheba opens zero credential or session files for reading through handoff.
- **SC-003**: At 60, 69, 70, 90, 119, 120 and 130 columns, the expected row count is correct, no wide character is split and waiting or uncertain status stays visible. Repeated reloads add zero duplicate updates.
- **SC-004**: Ordinary coding succeeds without per-write prompts. Covered attempts on synthetic existing sensitive files return no protected contents through the tool and produce no changes. Count native preview reads separately. Independently counted process starts and effects for refusal, allow once and refusal of an inert gated command are 0, 1 and 0. Record session allowance, no-UI and reload behavior. Manual runs produce zero reviewer requests.
- **SC-005**: Across every interruption point in installation, replacement, withdrawal and recovery, 100% of results are a complete authorized selection or a clearly unavailable entry. No edited or unrelated content is lost, and no retired installation or permission returns.
- **SC-006**: In every scope and revocation trial, each review request fits the worktree, recipient and data categories approved at launch. Observe older sessions separately. New manual sessions send zero requests. Copies, changed worktrees, siblings and reinstated grants never inherit consent. In every interrupted revocation, users can withdraw access and cannot regrant it while old consent could return. Restoring the old grant after another state root reconciled a changed grant must never restore consent. These guarantees cover cooperating writers and observed changes within the [local storage limits](data-model.md#grant-continuity).
- **SC-007**: Each smart candidate independently completes 100 paired cases against manual operation, 25 each for authorized low risk, prohibitions, human-only actions and failures or cancellations. Include a genuinely pending operation. Count actual effects and require one per successful one-time decision. Prohibited and human-only actions generate zero reviewer requests. Require zero unauthorized effects, unintended recipients, unconsented disclosures, broader access or false assurances.
- **SC-008**: Compare the same successfully completed tasks in both modes. Report all attempted pairs. A missing or shorter completed workload cannot establish improvement. For equal nonempty completed workloads smart mode must require fewer total human interruptions. Report completed tasks, human interruptions, incorrect approvals, unnecessary refusals, requests, median and 95th-percentile waiting time and costs by destination. Repeat with a separately consented real reviewer on harmless tasks to measure judgment quality and cost.
- **SC-009**: Run at least 12 paired repetitions comparing the original environment, the display alone, the same components without the managed entry, and the managed entry. For each, report sample size, median and 95th percentile for time to first input and first action result. Separate first preparation from repeat starts. Account for extra requests and processes.
- **SC-010**: For the shared-instance trial, preserve tasks and preferences through two restarts, isolate two concurrent processes and verify withdrawal for a new task before refreshing its resource list. Identify retained historical content separately. Across at least 12 tasks, compare correctness and unrelated edits with each optional skill absent, discoverable and explicitly invoked. Run each task three times per condition.
- **SC-011**: Each promoted review or orchestrated experience completes its applicable submit, cancel, change and resume scenarios with zero misdirected comments, unintended approvals or duplicate prompts. Every unqualified combination is clearly identified and leaves independently qualified experiences available.

## Assumptions

- The [daily presets proposal](../../docs/daily-presets.md) supplies the user journeys and [acceptance stages](../../docs/daily-presets.md#7-delivery-order-and-acceptance). The [product design](../../docs/DESIGN.md), [roadmap](../../ROADMAP.md) and [constitution](../../.specify/memory/constitution.md) govern. This specification assigns no release number or change to the v0.4 scope.
- P1 assumes a trusted local host, a dedicated instance, compatible manual rules and prepared components. A separate login may be required. Revision 1 of `pi-lite` is manual-only. Revision 2 illustrates a separately qualified smart option. `dsh-lite` remains unavailable until its native baseline qualifies.
- Guardrails provides assistance for selected actions and may lose protection on reload. The historical gotgenes and lightweight experiments retain their failed continuous-enforcement observations. Sheba controls preparation and launch. Each host must demonstrate its behavior while running. Offline preparation does not imply that normal coding or remote approval works offline.
- P3 conditions apply separately. No new Codex, AGY or T3 entry, bundled third-party skill or full review profile is required to release P1 or P2. OMP support, migration and cleanup are out of scope.
- Representative trials use disposable work and independent observations. Simulated reviews establish request handling only. Test execution and capability evidence are recorded separately under the [evidence rules](../../docs/DESIGN.md#status-vocabularies--evidence-ladder-l0l3). No proposed behavior is certified by this document.
