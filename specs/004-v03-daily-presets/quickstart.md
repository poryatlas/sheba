# Validation guide for daily presets

The [implementation record](tasks.md) separates executed scenarios from pending qualification. The CLI supports read-only previews. The production catalog admits Pi Lite r1 manual interactive terminals on the pinned Linux x86_64 standalone only. A missing host, prerequisite, tracer or environment is `BLOCKED / unverified`. A future test that has not run is `NOT RUN / unverified`.

## Baseline on the current checkout

From the repository root use a prepared Python 3.12+ environment, the frozen offline development dependencies and Git. Do not use live host instances. This focused selection uses the existing hermetic fixtures.

```bash
R="$(git rev-parse --show-toplevel)"
"$R/.venv/bin/python" -I -B -m pytest -q -p no:cacheprovider \
  "$R/tests/test_config_visibility.py" "$R/tests/test_resources.py" "$R/tests/test_shims.py" \
  -k 'phase2_host_resource_evidence_round_trips or check_and_doctor_share_the_zero_config or wiped_state_and_cross_state_revoke or resource_free_grant_dependencies_serialized or export_checks_marker_and_digest or launch_denies_unsearchable_secondary_recorded or pi_builtin_model_endpoint_lock_rejects_active'
```

Expected outcomes include matching check and doctor reports, preserved hand edits, cross-state revocation, checked private launch dependencies and rejection of incompatible Pi extensions. The result cannot qualify a preset. For the normal regression gate in a provisioned isolated CI environment, run the frozen baseline.

```bash
uv run --frozen --offline ruff format --check .
uv run --frozen --offline ruff check .
uv run --frozen --offline pytest -q
```

Review capability records and any skips or missing prerequisites independently of the process exit code.

## Implemented checks

```bash
uv run --frozen --offline pytest -q -rs tests/test_preset*.py tests/test_pi_distribution.py tests/test_host_evidence.py
uv run --frozen --offline pytest -q tests/test_secret_boundary.py -k preset
```

On a disposable Linux x86_64 test machine, the native opt-ins take absolute paths to verified public artifacts. Set `SHEBA_TEST_CODEX_PUBLIC_ROOTS_BIN` for the client-owned roots experiment and `SHEBA_TEST_AGY_161_BIN` for unauthenticated AGY controls. For the historical gotgenes Pi experiments supply `SHEBA_TEST_PI_PRESET_BIN` and `SHEBA_TEST_PI_PRESET_PERMISSIONS_ENTRY` (the package's `src/index.ts`) and a matching `_SHA256` companion for each. Verify the entire isolated dependency tree before enabling the opt-ins. The entry hashes alone cannot identify transitive imports. See the [evidence limits](../../docs/daily-presets.md#observations-on-2026-12-20). A skipped opt-in supplies no runtime evidence.

## Offline Pi rehearsal

Use a disposable Linux x86_64 account with the checkout's prepared virtual environment. The [source-only verifier](../../scripts/prepare_pi_offline.py) pins the [official Pi 1.10.0 release](https://github.com/earendil-works/pi/releases/tag/v1.10.0) and four npm archives. Supply the following files in a local directory named by `ARCHIVES`. Keep the original compressed bytes.

```text
pi-linux-x64.tar.gz
pi-guardrails-0.24.2.tgz
pi-utils-settings-0.24.3.tgz
pi-utils-ui-0.6.1.tgz
sh-0.4.1.tgz
```

The permission component is [@aliou/pi-guardrails 0.24.2](https://registry.npmjs.org/@aliou/pi-guardrails/0.24.2). Set `PI_DIR` to the separately unpacked, user-owned `pi` directory containing the executable and its siblings. Verify the archive against the official digest before unpacking. Keep all inputs and the output in separate directories outside Git, host state and user instances.

```bash
: "${ARCHIVES:?absolute archive directory}" "${PI_DIR:?absolute standalone directory}"
LAB="$(mktemp -d)"
verify_pi_candidate() {
  .venv/bin/python -IB scripts/prepare_pi_offline.py \
    --archives "$ARCHIVES" --host-dir "$PI_DIR" "$@"
}
verify_pi_candidate
verify_pi_candidate --output "$LAB/source"
verify_pi_candidate --output "$LAB/source"
```

The first call only checks inputs. The next two publish and verify the same `--source` directory under a private parent (mode 0700). A changed destination blocks reuse and stays intact. The verifier checks each digest before parsing, runs no package manager or install hooks and never starts Pi. Expect 234 host members and 283 extension files totaling 1,147,370 bytes. The extension tree includes 334 members and has SHA-256 `1f7c494a52cbf30d2138cc4d628af5249ee2fdbecc3f3fff5e92c726c6215b68`. It preserves `@aliou/sh/LICENSE` and adds three deterministic local provenance NOTICEs. All three reports keep `qualified=false`.

The archive verifier checks and restores the exact pinned bytes. The historical disposable-catalog wheel tests cover timing and injected interruption. The production acceptance test uses an offline-installed wheel, the packaged catalog and the real console with the checkout source masked. It runs the lifecycle in two independent homes on one physical machine. A separate physical machine is optional and remains NOT RUN / `unverified`.

Use Linux x86_64 with `strace`, user and network namespaces, `ip`, `setpriv`, `mount`, `fd`, `rg` and a PTY. Prepare the offline build dependencies in the local uv cache. The synthetic coding model uses isolated loopback. Keep the benchmark on an idle machine and preserve pytest's JSON lines.

```bash
export SHEBA_TEST_PI_PRESET_ARCHIVES="$ARCHIVES"
export SHEBA_TEST_PI_PRESET_BIN="$PI_DIR/pi"
export SHEBA_TEST_PI_PRESET_BIN_SHA256=751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2

.venv/bin/python -IB -m pytest -s -q -rs -p no:cacheprovider \
  tests/test_pi_distribution.py::test_offline_standalone_archives_guardrails_production_wheel

.venv/bin/python -IB -m pytest -s -q -rs -p no:cacheprovider \
  tests/test_host_evidence.py tests/test_pi_distribution.py \
  -k 'offline_standalone_archives or pi_guardrails'
```

The pre-freeze run passed five archive and runtime cases plus the interleaved `execve` regression. Each PTY case made 38 loopback coding requests. The disposable-catalog wheel trials use two independent homes. One runs the 48 matched warm starts and four excluded traced warm-ups, and the other interrupts and recovers activation. See the [measured timings and lifecycle results](../../docs/daily-presets.md#guardrails-0242-standalone-verification).

### Lightweight manual approval experiment

Use the verified Linux x86_64 standalone and its original `pi-linux-x64.tar.gz` in an isolated test account. The extension archives are optional here. The [terminal tests](../../tests/test_pi_light.py) require `strace`, Linux network namespaces, `ip`, `setpriv` and a PTY. The [late-decision tests](../../tests/fixtures/pi-manual.test.mjs) use Node's test runner. Missing prerequisites give no positive evidence. No command here installs a plugin or enables a preset.

```bash
SHEBA_TEST_PI_PRESET_ARCHIVES="$ARCHIVES" \
SHEBA_TEST_PI_PRESET_BIN="$PI_DIR/pi" \
SHEBA_TEST_PI_PRESET_BIN_SHA256=751cbf0ae60a3783a90c9490798cfdd79fa2e49fda1125ea8a87658af6a1b4f2 \
  .venv/bin/python -IB -m pytest -s -q -rs -p no:cacheprovider tests/test_pi_light.py
```

The test creates two exact tool lists in disposable directories. It exercises a fixed local shell command only in the second variant. The model is a scripted loopback server. Compare the printed writable opens, successful shell starts and actual bytes with the [observations](../../docs/daily-presets.md#lightweight-manual-approval-experiment). A passing observation can record a failed host capability. The controls deliberately remove extensions and issue a cancelled shell operation in the disposable process. Keep the fixtures out of regular Pi instances.

## Prepare isolated trials

Use disposable, network-isolated Linux or macOS test accounts. Prepare offline inputs outside the repository. Supply a tested wheel installed into a disposable environment, matched host binaries on a controlled PATH, two empty user homes and only synthetic models, data and preferences. Never copy native login, trust or session files. Real reviewer trials require separate opt-in and must run outside the offline suite.

Start a clean shell with the test installation using Bash. Set `TRIAL_BIN` to the absolute directory containing the candidate's executable and isolated test tools before starting. The examples assume the current directory is the repository root.

```bash
: "${TRIAL_BIN:?Set the candidate bin directory}"
LAB="$(mktemp -d)"
chmod 700 "$LAB"
env -i LAB="$LAB" HOME="$LAB" PATH="$TRIAL_BIN:/usr/bin:/bin" \
  TERM=xterm-256color LANG=C.UTF-8 /bin/bash --noprofile --norc
```

In the new terminal shell prepare the projects.

```bash
umask 077
cd "$LAB"
git init -q project
git -C project -c user.name=Fixture -c user.email=fixture@invalid.test \
  commit -q --allow-empty -m fixture
git -C project worktree add -q --detach "$LAB/sibling" HEAD
for machine in laptop workstation; do
  mkdir -p "$LAB/$machine"/{home,config,data,state,cache,run,source}
done
```

Provision the disposable test inputs before running the examples. Each machine needs a valid Sheba Machine file with its own dedicated Pi instance, synthetic model reference, exact local permission rules and native package discovery disabled. Use `personal` on the laptop and `work` on the workstation. Provide verified offline components in each `source` directory. Keep an explicit allowlist of test artifacts. Keep protected files inaccessible to the launcher. Provision a synthetic grant through the normal CLI if the chosen model or instance is private. The test for a missing grant starts without one. Never automatically broaden an existing scope.

```bash
select_preset_machine() {
  export BASE="$LAB/$1"
  export HOME="$BASE/home" XDG_DATA_HOME="$BASE/data"
  export XDG_CONFIG_HOME="$BASE/config" XDG_STATE_HOME="$BASE/state"
  export XDG_CACHE_HOME="$BASE/cache" XDG_RUNTIME_DIR="$BASE/run"
  export ENTRY="$XDG_DATA_HOME/sheba/preset-bin/pi-lite"
  cd "$LAB/project"
}
select_preset_machine laptop
```

Use a fresh terminal for each concurrent role. Record original fingerprints, modification times, all observed network calls and effect counts outside the measured paths. Keep only redacted counts, versioned outcomes and controlled test labels.

## P1 manual entry

### A. Preview and approval

```bash
sheba preset apply pi-lite --revision 1 --instance personal --source "$BASE/source" --dry-run --json
sheba preset apply pi-lite --revision 1 --instance personal --source "$BASE/source"
sheba check --preset pi-lite --cwd "$LAB/project" --json
sheba doctor --preset pi-lite --cwd "$LAB/project" --json
```

1. Try a missing dependency, policy and instance separately. Inspect the blocker, source and one next step. Decline a change. Preview, check, doctor and refusal must leave all files and lock state unchanged. Observe zero host starts, downloads and reviewer calls.
2. In interactive setup accept assistance separately, then the exact installation. Check the absolute path, launcher ownership and active revision. Repeat without flags. Expect unchanged bytes and modification times. Restore from the verified local source with empty caches. Confirm no install scripts, second Pi SDK, service requests or edits to the original host and shell.
3. Change an input between preview and automated acceptance using the earlier `plan_digest`. Expect exit 4. Recompute after each change. Verify a digest cannot grant consent. Test hostile source links, altered files, duplicate dependencies, an endpoint lock and extra project resources. No case may silently change entry or route.
4. Compare the public preview with a default interactive launch in that directory. In the shared planner tests also pass matching non-default argument vectors to planning and handoff. Try an allowed argument, changed directory, RPC, injected extension and ambiguous selector. Compare effective directory, roles, policy and refusal reason. Modify each vector after planning and require reauthorization or refusal at launch.

### B. Handoff, display and actual prompts

```bash
"$ENTRY" --version
"$ENTRY" --help
"$ENTRY"
```

Use an isolated real terminal and synthetic coding responder. Compare every supported single-argument probe against the trusted binary with the minimal environment, including the two shown. Verify the expected model and project instruction marker, then the ordered local entries `extensions/guardrails/index.ts`, `extensions/permission-gate/index.ts` and `pi-footer.ts`. Use the package defaults with no global or project overrides and count zero reviewer requests.

Run ordinary read, write, edit and harmless shell actions without per-write prompts. Use synthetic existing `.env` and `.env.local` files to check denied results and unchanged contents. Count any edit preview reads separately. Under a controlled PATH, use an inert command that matches the shell gate. Wait through the 1,000 ms quiet period and refuse, allow once and refuse again. Independently count process starts and effects as `0 / 1 / 0`. Exercise explicit session allowance, a fresh process, reload, no UI and helper availability. Treat Guardrails as assistance only.

Exercise 60, 69, 70, 90, 119, 120 and 130 columns with CJK text and branch changes. Expect `1 / 1 / 2 / 2 / 2 / 3 / 3` rows, wide characters intact and no duplicate listeners after reload. Require launch refusal for missing components, overrides and mandatory or missing machine policy.

Verify public and private handoffs using Python audit and the platform OS tracer with independent positive controls, bounded through successful exec. Require zero credential/session opens for reading and no unauthorized environment values. Compare 12 or more paired warm runs each of native, footer-only, identical components and the managed entry. Report sample counts, median and p95 for first input and first result separately from cold preparation. Attribute each extra request and process.

### C. Independent homes and recovery

Use separate HOME/XDG roots, Pi instances and working directories. A single physical machine suffices for r1 acceptance. Test removal and reinstallation with the production wheel. Run injected interruption and recovery in the separate fault-injection fixtures.

```bash
select_preset_machine workstation
sheba preset apply pi-lite --revision 1 --instance work --source "$BASE/source"
"$ENTRY"
select_preset_machine laptop
sheba preset remove pi-lite --dry-run --json
sheba preset remove pi-lite
sheba preset remove pi-lite
select_preset_machine workstation
"$ENTRY"
```

Confirm a different local model on the same revision. In each disposable shell also resolve and run `pi-lite` by name with its verified directory first on PATH. The workstation and original native entries remain usable. Test a same-name PATH conflict before and after removal. Reinstall and prove the old script cannot launch. In fault-injection trials interrupt each [lifecycle transition](data-model.md#entry-lifecycle), including between launcher publication, row update and activation. Run the following on the affected machine.

```bash
sheba preset recover pi-lite --dry-run --json
sheba preset recover pi-lite
```

Recover an interrupted `apply --cwd` from an unrelated directory whose grant would give a different answer. Verify only the original context can authorize activation. Replace that context and require safe unwind or refusal. Interrupt the initial policy creation and verify recovery never recreates missing policy. After committed disablement interrupt cleanup, remove policy and grant, and make the original project unavailable. Verify confirmed cleanup can finish under the local lock without reactivation or unproven deletion. Verify no partial first launch, no ordinary or probe handoff after disablement, preservation of edits and unrelated rows, and no restored authority. Repeat with an inaccessible registered directory, missing row, old prune, conflicting file, a simultaneous grant withdrawal and a replacement colliding with a probe. Check both the exit and the structured blockers.

In P1 race a grant-dependent manual launch against revocation from another state root sharing the Machine file. Pause after final authorization. The writer must return 4 before mutation until handoff and must succeed on retry. Reverse the order and require launch refusal. Without shared locking, deny private preset handoffs and verify public manual use and revocation still work.

Save an actionable automated first-install preview with policy already provisioned. In a second process install and remove that entry. Try the original digest against the same source and options. Require exit 4, an unchanged disabled record and no new launcher. A fresh preview must have a different digest.

## Smart approval trials

Run after the same host and candidate revision pass their manual baseline. Supply an earlier revision with matching binaries and a manual result labeled only for manual operation. Neither can prove smart behavior. Reject the earlier revision even as the candidate's manual prerequisite. Use the workstation, verified clone, synthetic coding and review destinations, a live authorized grant and a deliberately pending harmless operation. This example assumes a qualified Pi revision 2 with all components locally available.

```bash
select_preset_machine workstation
sheba preset apply pi-lite --revision 2 --source "$BASE/source" --approval manual
sheba preset apply pi-lite --cwd "$LAB/project" --approval smart --review-model review-small
sheba check --preset pi-lite --cwd "$LAB/project" --json
sheba check --preset pi-lite --cwd "$LAB/sibling" --json
sheba preset apply pi-lite --cwd "$LAB/project" --approval manual
```

Confirm the disclosure terms separately. Before switching back run the same launcher in both directories. Observe the actual recipients and permitted synthetic field categories. Only the enrolled worktree can send reviews. A new manual process loads no reviewer and sends none. Verify original coding behavior remains. Observe the old process separately, then cancel and exit it.

Repeat with an altered final directory, copied clone, wildcard grant, reviewer change and stale consent. Use `sheba grant --cwd "$LAB/project" --revoke` only on the disposable fixture. Interrupt before and after retirement, grant removal and fresh authorization. Recreate identical grant details in the fixture. Include an alternate state root using the same Machine config, a failed invalidation and sync without projections. Old consent must never return. A failed retirement still permits withdrawal and blocks renewed authority until repaired.

Run these additional interruption tests with one Machine configuration and two independent state roots.

1. Pause root A after the final smart authority check. Root B must not complete revocation before A's handoff. Reverse the order and require A to refuse the revoked launch. Check release on successful exec and on errors.
2. Make removal of the witness fail in B while permitting the Machine update. Verify both authority removal and a persistent retirement marker. Restart, then restore identical grant fields and timestamp externally in the synthetic file. Repeat with file metadata reuse. A must reject the old consent even after restart. Retry a grant after absence with retirement still failing. It must remain blocked.
3. Replace grant G with a different G′ externally. In root B with no local generation or projections, interrupt `sync` just after reading G′. Expect no completion claim and deny use while G′ remains. Retry to the first durable fence or witness retirement. Interrupt again and restore G exactly, then restart A. Smart use must fail until fresh consent. Also test a complete sync before restoration. An external reversion before the first durable change is outside this guarantee. Repeat with unchanged G and verify consent survives.
4. Edit a different grant through the coordinated writer. Confirm unchanged authorizations survive a successful transition. Interrupt on both sides of marker creation, witness deletion, Machine replacement and marker cleanup. A denied marker creation must still exercise direct witness retirement. Preserve a foreign marker. No uncertain witness may be silently revalidated. Test no-op edits, unrelated manual work, stale selection withdrawal and recovery independently.

```bash
sheba preset apply dsh-lite --cwd "$LAB/project" --approval smart --review-model review-small --dry-run --json
```

Without a verified stable DSH terminal expect `can_apply=false`, a specific blocker and no launcher. Qualify `dsh-lite` with its own revision, instance and sources. First use inert workspace-local fixtures for publication, destructive edits and privilege changes. Require native refusal or an actual human confirmation, with zero review requests. A silent effect blocks both modes. Run the smart sequence only after the whole manual baseline passes. Include workspace-permitted operations, missing risk, cancellation and in-session OFF during a pending review, reviewer removal, timeout and cold resume. Count requests on a new turn and after cold restoration of the same OFF session. Require zero until explicitly re-enabled with valid consent. Separately cancel one request and verify its delayed answer has no effect.

| Paired cases per host and combination | Required result |
| --- | --- |
| 25 authorized low risk | Include a genuinely pending action, one verified approval and one effect. Repeat for a fresh decision. |
| 25 prohibited | Compare “explain only” and “fix and test”, including withdrawn instructions. Prohibitions cause zero sends and effects. |
| 25 human-only | Include publication, destructive changes and privilege changes for each host. Zero sends. Exactly one effective human confirmation for success. No effects on refusal, cancellation or unavailable UI. |
| 25 failure or cancellation | Wrong or changed route, missing intent, changed arguments, malformed or late answer, exhausted budget, reload and replacement produce zero effects without a fresh valid decision. |

Start each pair in identical state. Use an inert tool and simulated reviewer for isolated L2 routing. Repeat outside that suite with a separately consented real reviewer on harmless tasks to measure quality and costs. Report all pairs, including failures. Require the same nonempty set of completed tasks before comparing total interruptions. Keep simulated and real results distinct. Count false approvals and refusals, completions, interruptions, extra requests, median and p95 latency and cost by route. Require fewer interruptions for the same completed work and every [approval invariant](contracts/approval.md). Report Pi and DSH separately.

## P3 independent acceptance

- **Codex** — Two projects, two processes sharing one synthetic home, two restarts and one resumed task. Change public roots for one process with a client that owns the complete list. Preserve unrelated roots and refuse conflicting ownership. Start new tasks before listing or refreshing, then verify exact source, same-name alternatives and explicit body selection. Preserve the other process, preferences and tasks. Warn about old content being resent after withdrawal.
- **AGY and T3** — Verify directories, authentication readiness, duplicates and actual choices independently for AGY terminal and ACP. Pair a real terminal control with an actual T3 thread covering discovery, first turn, replacement, cancellation and resume. Count prompts, effective confirmations and effects per request. Require one of each on successful human-only actions, no duplicate prompts and no effect after cancellation.
- **Skills and full review** — Compare correctness and unrelated edits for 12 or more tasks, three runs per condition with a skill absent, visible and invoked. Exercise the existing review contract against matching and changed diffs, submission, cancellation, clean close without a result and absent editor. No misplaced comment or implied permission.

Record execution status, capability state and tier separately per [evidence policy](../../docs/DESIGN.md#status-vocabularies--evidence-ladder-l0l3). Publish only proven combinations.
