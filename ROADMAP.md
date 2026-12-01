# Sheba Roadmap

[README](README.md) · [Design](docs/DESIGN.md) · [Contributing](CONTRIBUTING.md) · [简体中文入口](README.zh-CN.md)

---

> **Delivery Policy**: Start with one command, one host, and one urgent daily question — zero writes, zero Sheba config required. Every milestone below defines **planned acceptance commands** to ship alongside its implementation (no product code or tests exist on `chore/repo-init` yet). Any missing host binary, unavailable OS tracer, or skipped test keeps the corresponding capability strictly `unverified`.

## Horizon Overview

| Release | Core Question | Primary Deliverable |
| --- | --- | --- |
| **[v0.1](#v01--diagnose-pi-model-selection)** | Why did Pi select different models in Terminal vs. T3 Code? | Read-only `sheba check [--json]` for Pi |
| **[v0.2](#v02--explain-codex-native-selection)** | Which native settings & evidence explain a Codex launch? | Read-only `sheba check --host codex [--json]` |
| **[v0.3](#v03--safely-change-one-pi-project-model)** | How to update one Pi project model without losing hand-edits or breaking sibling instances? | Interactive `claim`, `release`, `sync`, `recover`, `grant` for `.pi/settings.json` |
| **[Future](#future--reproduce-project-checks-in-ci)** | Team CI checks, optional editor UX, extra hosts & OS hardening | `sheba check --ci` first; remaining candidates on demand |

---

## v0.1 · Diagnose Pi model selection

- **Core question**: Why did Pi in the same Git worktree select different models across a direct terminal and a T3 Code thread?
- **Deliverables**:
  - `sheba` / `sheba check [--json]` running offline with zero config, zero initialization, and zero disk writes.
  - Redacted, versioned JSON report separating `Declared` (empty in `v0.1`), `On-Disk`, `Runtime Observed`, and observable host-managed policy ceilings, plus explicit `--evidence -` input for redacted session-bound readouts.
  - When original session evidence is absent, report `runtime_observed = unverified` with bounded candidate causes and the exact missing evidence.
- **Out of scope**: Any disk writes, `sheba.toml` / multi-layer merge, `plan` / `diff`, model catalogs, full rules/skills inventory, Codex, `check --ci`, `sheba.nvim`.
- **Exit gate**:
  ```sh
  uv run --frozen --offline pytest -q tests/test_observe.py tests/test_secret_boundary.py tests/test_host_evidence.py::test_pi_observe
  ```
  - Pass synthetic same-worktree cases: **A1** (explicit CLI `--model` override), **A2** (ancestor-aware trust gate with interactive approval vs. non-interactive fallback), **B** (missing T3 session readout -> `runtime_observed = unverified`), a matching no-fault control reporting zero divergence, and **confirmation that any present Sheba `host.toml` / `sheba.toml` is ignored in `v0.1`**.
  - Isolated `HOME`/`XDG`/host roots assert zero writes to repo or host state; OS tracer with positive control confirms zero readable open attempts on canary credentials/sessions and zero secret leakage in stdout/stderr/JSON.
  - Pinned isolated Pi instance passes `L2`; only session-bound evidence from the real entry grants `L3` (a fresh RPC subprocess proves only itself).

---

## v0.2 · Explain Codex native selection

- **Core question**: Which native settings did this Codex launch read, and what evidence explains its final selection?
- **Deliverables**:
  - `sheba check --host codex [--json]` reusing the `v0.1` report contract.
  - Read-only inspection of launch `cwd`, instance root (`CODEX_HOME`), `[projects]` trust, observable managed constraints (`/etc/codex/requirements.toml`, `managed_config.toml`), and Codex `0.134.0+` native `<name>.config.toml` profiles (emitting `--profile` launch hints only when version behavior is verified).
- **Out of scope**: Installing profiles, patching global `config.toml`, any write commands, `check --ci`, `sheba.nvim`.
- **Exit gate**:
  ```sh
  uv run --frozen --offline pytest -q tests/test_observe.py tests/test_secret_boundary.py tests/test_host_evidence.py::test_codex_observe
  ```
  - Against a pinned isolated Codex version, separately verify **profile present**, **launch flag forwarded**, and **original session selected**; removing the session readout leaves the first two valid while downgrading selection to `unverified`.
  - Cover trusted vs. untrusted projects, opaque managed policies, unknown Codex versions, zero disk writes, and zero-secret-open boundaries.

---

## v0.3 · Safely change one Pi project model

- **Core question**: How can a developer update one project's Pi model while preserving hand-edits and protecting other Pi instances sharing the same worktree?
- **Deliverables**:
  - Interactive `claim`, `release`, `sync`, `recover`, plus minimal project/private inputs (`<worktree>/sheba.toml`, `0600` `host.toml`, `clone-id`, and `grant` whenever the bound provider's `visibility` requires authorization).
  - Sole writable host target: `<worktree>/.pi/settings.json` atomic field group `/defaultProvider` + `/defaultModel` for already-registered models only (prioritizing existing `.pi/` parent dirs; missing `.pi/` may emit native init guidance).
  - Normative 11-state `B / C / D` decisions, pure-Python byte-preserving JSON edits, multi-instance same-provider-name different-endpoint blocking, single `state.lock` + `v1/ledger.json`, and 3-rule `recover`.
- **Out of scope**: Global `models.json` writes (`--scope machine`), unattended `apply --no-input`, `rollback`, Codex writes, `base`/`machine-role`/`project-local` layers, `sheba.nvim`.
- **Exit gate**:
  ```sh
  uv run --frozen --offline pytest -q tests/test_observe.py tests/test_decide.py tests/test_json_edit.py tests/test_sync_recover.py tests/test_secret_boundary.py tests/test_host_evidence.py::test_pi_write_window
  ```
  - All 11 `(B, C, D)` states pass; sibling drift blocks group writes; all-`noop` writes zero bytes; unauthorized JSON spans match byte-for-byte while semantic diff matches the exact planned keys and values.
  - Default `visibility = "granted-projects"` (including when `visibility` is omitted on an ungranted clone), revoked `grant`, `0644 host.toml` (`exit 2`), post-confirm input change, `state.lock` contention, and dual-instance same-provider different-endpoint mismatch all block writes (`exit 4` on write guards).
  - Without `pending`, replacing the target file with identical bytes on a new `(st_dev, st_ino)` (or losing `v1/ledger.json`) invalidates the prior claim so the next `sync` returns `needs_claim` (`exit 4`) and preserves the file; interruptions across all 4 commit boundaries reconcile cleanly via 3-rule `recover` (parent `(st_dev, st_ino)`, target identity, and whole-file digest; identical bytes with changed inode halts with exit `4`).
  - **Decisive write gate**: Positive exclusive write-window evidence on the pinned `host@version x target` plus one real state-changing `L2` write (advisory `flock`, user confirmation, or repeated reads never suffice). Without that proof, `.pi/settings.json` stays strictly read-only with redacted diff and native edit guidance.

---

## Future · Reproduce project checks in CI

- **First candidate (`sheba check --ci --json`)**:
  - **Entry condition**: Active team usage of committed project declarations (`sheba.toml`).
  - **Exit gate**: `uv run --frozen --offline pytest -q tests/test_check_ci.py` proving identical JSON and exit codes (`0` pass, `1` policy/missing required evidence, `2` invalid declaration) across a clean `HOME` and a dirty `HOME` with corrupt `host.toml`, broken inherited selectors, and stale `v1/ledger.json`.
- **Additional demand-driven candidates** (scheduled only with concrete user demand and standalone gates):
  - **Editor UX**: Optional zero-plugin `sheba.nvim` (`0.10+`) over `sheba --json` with visible terminal-split handoff (no standalone fullscreen TUI).
  - **Config & Host Expansion**: Extra layers (`base`, `machine-role`, `project-local`), machine-scope global `models.json` registration, constrained `apply --no-input` / reconstructible `rollback`, and additional hosts (`agy`, Claude Code, OpenCode, DSH).
  - **Future Hardening**: Linux `openat2` / `STATX_MNT_ID`, FD-bound Linux/Darwin extended ACLs, `setgid`/`fchown` normalization, multi-writer resumable workflows, host power-loss `fsync` ordering proofs, and independent runtime credential isolation (`sheba run` / local proxy).
