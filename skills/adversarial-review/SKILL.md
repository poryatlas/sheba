---
name: adversarial-review
description: Challenge designs and diffs with reproducible evidence and report test execution and host capability separately.
---

# Adversarial review

1. Pin the spec, base and head revisions, effective configuration, and test environment. State the invariant each change must preserve and the impact if it fails.
2. Trace the changed entry point through authorization, state mutation, and host handoff. Check missing or revoked grants, stale inputs, partial failure, retry, and concurrency where the diff can affect them. For zero-secret-open claims, use synthetic canaries and positive controls for both the Python audit hook and the OS tracer. Bound launch observations at `execve`.
3. Reproduce suspected defects with the smallest relevant fixture. For each finding, give severity, the affected path and line, the trigger, expected and observed results, and a command or trace that another reviewer can check. Use sanitized excerpts and keep credential stores and transcripts closed.
4. Record separate `ExecutionStatus` and `CapabilityState` fields. Attach the evidence tier, host and version, instance, entry mode, and scope to capability claims.

| `ExecutionStatus` | Meaning |
| --- | --- |
| `PASS` | The check ran and observed the expected behavior. |
| `FAIL` | The check ran and observed a failure. |
| `BLOCKED` | A missing prerequisite prevented a conclusive run. |
| `NOT RUN` | The check was omitted. |

| `CapabilityState` | Meaning |
| --- | --- |
| `passed` | Evidence confirms the capability for the recorded target. |
| `failed` | Evidence shows a failure on the supported surface. |
| `unmet` | Pinned host evidence confirms the native surface is unsupported. |
| `unverified` | Evidence is missing, inconclusive, or invalidated. |

A passing test of an unsupported capability's refusal can yield `PASS` and `unmet`. Use `BLOCKED` and `unverified` when the pinned host or required tracer is missing, and record `projected`, `enumerated`, and `selected` using observations from each stage. Verify runtime selection in the claimed host and session type.
