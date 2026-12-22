# Installation and launch contract

[CLI](cli-contract.md) · [Entry lifecycle](../data-model.md#entry-lifecycle) · [Approval](approval.md) · [Existing shims](../../../docs/DESIGN.md#32-t3-code-exported-launchers-sheba-export-bin--invocation-topologies)

## Single-entry publication

Use the named-profile form of the existing exporter. Validate all four reserved host names, configured profiles and shim names, catalog target, existing installation and registered paths before writing. A proposed name may match only its own verified installation. A pre-existing hand-written profile keeps working. It blocks installation under its name. Check canonical identities even when paths differ. Reject bulk export or prune into the reserved preset directory or its aliases, including with force. Preserve recursion checks across all registered directories.

Use the existing marker and exact `v1/shims.json` row. Merge only the target row, under `state.lock`. Activation requires matching name, installation ID, recorded script identity, management marker, digest, Sheba executable, row and active binding. A script alone, matching bytes alone or a matching row alone is insufficient. A missing, replaced or conflicting file remains untouched. Never infer ownership from a path. Keep other entries' changes during recovery. If a registered directory cannot be searched, report the affected directory and restoration action. Revocation must remain independently available.

Fixed invocation for a generated launcher, with literal, individually encoded arguments and the existing safe executable selection.

```text
/absolute/sheba _preset-launch --name pi-lite --installation-id ID -- [native arguments]
```

Use the dedicated private verb so older versions reject it. Do not add options to the legacy private parser that could reach a native host. Parse a strict prefix, then preserve the exact argument vector. No configuration, policy, model, private path to the instance or credential in the script. The installation ID is public and never sufficient for access. Dispatch into the same launch core as `_launch`. Do not expose the private verb via completion.

## Handoff sequence

1. Resolve the invocation against its fixed entry. Reject recursion and untrusted binary resolution using canonical paths, device and inode and every registered export location. Do not run a version subprocess to identify an untrusted binary. Verify against the admitted local artifact, including interpreter and host package where applicable.
2. For **one exact metadata argument** from the host's existing allowlist, bypass Project, policy, grant and TTY resolution. Under the existing lock, confirm active ID, script, row and trusted binary through `execve`. Pass only the original argument and the existing minimal environment (`PATH`, `HOME`, `TERM`, `TMPDIR` and `LC_ALL=C`). No preset flags or components. Preserve output byte for byte. A disabled installation cannot probe. Host help may initialize native resources. Test each exact argument under an isolated native HOME for zero review requests. A failure blocks promotion of the affected combination. Never claim control of arbitrary user extensions after handoff.
3. For **ordinary launches**, parse the host grammar before choosing the worktree. Reject ambiguous and unsupported input, injected extensions, additional profiles, role or model overrides outside the verified set, discovery or trust changes, redirected input/output, RPC, print, JSON, service and orchestration modes. A metadata flag combined with other arguments is never a probe. Accept a directory override only when the adapter can unambiguously resolve and reproduce the actual directory. Pin the directory and recheck its identity through handoff.
4. Load the three existing layers with the final directory and original policies. Reject attempts to reference generated IDs from Project or clone overrides. Build the transient flat Machine selection for this named invocation. Respect caller precedence within the permitted grammar. Verify the final resolved instance, coding route and reviewer independently, including endpoint restrictions, private dependencies and visibility. A missing, copied or unauthorized clone grant never falls back to a default provider. Preserve applicable project instructions.
5. Select the worktree's committed mode. Check operator policy, consent, trusted artifact, all actual extension sources in order, transitive peers, native policy and incompatible resources. No skill, MCP or rule projections on this first entry. A conflicting selection blocks use with a redacted source. A stale smart choice requires an explicit decision. Never auto-install, combine unverified extensions or switch modes when a dependency is missing.
6. Re-read activation, authority, directory and trusted inputs under the same lock until `execve`, including public operations with no grant or projection. Any grant-dependent preset handoff, including a manual private binding, also holds the [shared Machine directory lock](../data-model.md#grant-continuity) from final checks through exec. Require this coordination from P1. Refuse affected launches if unavailable. Exact probes and purely public launches keep their state lock alone. Avoid double-locking the ordinary launch path. Resolve needed locks before any handoff, fail on changes and release descriptors on successful exec. Use the common child environment filter for every unauthorized private provider and MCP variable. Preserve unrelated caller variables within the adapter contract. Send zero extra stdout bytes, use redacted stderr on refusal. No resident Sheba process.

## Pi terminal acceptance

Pi Lite revision 1 qualification is pinned to the Linux x86_64 Pi 1.10.0 standalone with Guardrails 0.24.2.

The optional Machine-only `hosts.pi.preset_binary` selects the same absolute executable for preparation, recovery, exact probes and normal launch. Without it use ordinary trusted resolution. Never fall back after an explicit selection fails. Keep the standalone root separate from the dedicated instance, imports, state and exported launchers. Require the executable and the complete extracted tree to match one qualified manifest. Check every member again before handoff and execute the pinned descriptor. Refuse an in-place change since hashing or a platform without descriptor execution.

For normal Pi preset launches, strip inherited `NODE_OPTIONS`, `NODE_PATH`, `PI_PACKAGE_DIR`, `JITI_*`, `BUN_*` and `BUNFIG_*` settings. Fix `PI_OFFLINE=1` and `JITI_FS_CACHE=0` before validating provider bindings. Exact probes keep the minimal environment above. The offline setting cannot isolate arbitrary extension code from the network.

Repeat the launch with the same dedicated instance after a completed task. Native Pi may store `lastChangelogVersion` in its settings. Accept that marker only when it exactly matches the independently verified host version. Leave it on disk. It conveys no evidence of host identity or approval readiness.

Test a dedicated instance whose settings select no automatic packages. The candidate uses `PI_CODING_AGENT_DIR`, `PI_OFFLINE=1`, `--no-extensions`, `--no-skills`, `--no-mcp`, `--no-approve` and explicit local `-e` paths. Confirm the exact arguments, actual loaded components and effective settings on the target release. Verify absence of extra packages, hooks, reviewers, skills and MCP. Leave native project context available. Check saved project and parent trust, session location and endpoint policy separately. Decline incompatible settings without changing them.

| Combination | Ordered extensions | Evidence required |
| --- | --- | --- |
| Pi Lite r1 manual | `extensions/guardrails/index.ts`, `extensions/permission-gate/index.ts`, `pi-footer.ts` | Pass these three local entries in order. The first two share one permissions component. Verify built-in defaults, zero reviewer requests and the assistance limits. |
| Pi Lite r2 manual candidate | Approved permission framework, first-party display | Establish the separate revision 2 baseline before smart trials. |
| Pi smart candidate | Approved classifier, framework, display | One registration before the framework, verified route and no overlapping handlers. |
| DSH | Separate native adapter | No Pi flags. Require the DSH baseline in the [approval contract](approval.md). |

Use the pinned Guardrails defaults for r1. Accept an absent or empty dedicated extension configuration directory and reject unexpected Guardrails global, project or parent overrides. Report the mismatch and preserve local files. `--no-approve` controls Pi project trust. The Guardrails shell prompt is separate.

The first-party footer uses Pi's public `setFooter` API. Use themed text, terminal cell widths and public counters and branch events. No patched fonts, Git subprocesses, model requests, polling or transcript reads. Dispose subscriptions on replacement and reload. Do not interfere with prompt input or approval dialogs.

| Width | Visible content in priority order |
| --- | --- |
| Below 70 | One row with pending, stale or unknown prompts first, model, effort, activity and context pressure. Elide lower-priority fields safely. |
| 70–119 | Two rows. Add provider, project and branch on the first, context counts and active tools on the second. Omit long bar and secondary totals. |
| 120 and above | Three rows. Include project and branch at right, then context and tool counts with a bar, then usage, cache, estimated cost and elapsed time. |

Use `--` for unknown costs. Omit unsupported rates. Never split a wide character or leave a stale ready indicator. Losing readiness must replace that status with restart guidance. A display cannot warrant continuous enforcement.

## Compatibility

Keep the default shims, hand-written profile shims, public CLI and native write gates unchanged. Explicitly targeting the new directory with older bulk tools is unsupported. Treat resulting missing ownership as a conflict until confirmed retirement. An ordinary export outside the reserved directory cannot claim an installed name. A launcher from a retired generation cannot bind to a reinstallation. Recheck aliasing, simultaneous unrelated row updates and removal racing both help and ordinary launch.
