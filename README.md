<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Sheba Logo">
</p>

<h1 align="center">Sheba</h1>

<p align="center">
  <strong>Cross-entry configuration observatory and conditional field-level reconciler for local Coding Agents.</strong>
</p>

<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="docs/DESIGN.md">Design</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="LICENSE">MIT License</a>
</p>

---

> **Status**: Pre-code specification and repository guardrails phase (`v0.1` has not shipped yet). CLI examples below preview the planned `v0.1` interface.

## What Sheba Solves

When you run local Coding Agents (**Pi**, **Codex CLI**) from both a **direct terminal** and an **orchestrator** (such as T3 Code), the same Git worktree can silently pick different models or settings.

Sheba starts with one zero-config, read-only job: **explain what won and why**, without touching credentials, sessions, or host files.

- **Zero-config observation (`v0.1`)**: Run `sheba check` in any repo — no `sheba.toml`, no initialization, zero disk writes.
- **Honest evidence**: Separate `Declared`, `On-Disk`, `Runtime Observed`, and host-managed policy ceilings. Missing session evidence stays `unverified` with bounded candidate causes — never guessed from disk or a fresh probe.
- **Zero-secret-open boundary**: Default commands never open credential or session files (`auth.json`, OS keychains, `sessions/`).
- **Conditional narrow writes (`v0.3`)**: Only after a pinned host version and exclusive write window are empirically verified, update `.pi/settings.json` (`/defaultProvider` + `/defaultModel`) with 11-state drift protection and deterministic recovery; otherwise stay read-only with exact native commands.

## Preview (`v0.1`)

```sh
# Inspect Pi model resolution in the current worktree (zero writes)
sheba check --json
```

```json
{
  "schema_version": 1,
  "host": "pi",
  "entry": "t3:pi-base-local",
  "declared": null,
  "on_disk": { "provider": "corp", "model": "fast-v2", "source": ".pi/settings.json" },
  "runtime_observed": {
    "status": "unverified",
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  }
}
```

**Reading `unverified`**: `on_disk` only proves what is written in `.pi/settings.json`. Without a redacted session-bound readout from the original orchestrator thread (supplied explicitly via `--evidence -`), `runtime_observed.status` stays `unverified` instead of claiming that disk matches runtime.

## Delivery Plan

| Release | Focus |
| --- | --- |
| **[`v0.1`](ROADMAP.md#v01--diagnose-pi-model-selection)** | Read-only `sheba check [--json]` diagnosing Pi model divergence across terminal and orchestrator entries. |
| **[`v0.2`](ROADMAP.md#v02--explain-codex-native-selection)** | Read-only `sheba check --host codex [--json]` covering Codex native layering, trust, and profiles. |
| **[`v0.3`](ROADMAP.md#v03--safely-change-one-pi-project-model)** | Interactive narrow write (`claim`, `release`, `sync`, `recover`, `grant`) for `.pi/settings.json` once its write window is verified. |
| **[`Future`](ROADMAP.md#future--reproduce-project-checks-in-ci)** | `sheba check --ci`, optional `sheba.nvim`, additional config layers/hosts, global registration, and OS/power-loss hardening on demand. |

See [docs/DESIGN.md](docs/DESIGN.md) for the authoritative architecture and contracts, and [ROADMAP.md](ROADMAP.md) for milestone exit gates.

## Local Contributor Setup

Enable the repository's POSIX Git guardrails before committing:

```sh
git config --local core.hooksPath .githooks
```

## License

Released under the [MIT License](LICENSE).
