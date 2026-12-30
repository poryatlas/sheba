# Sheba Roadmap

[README](README.md) · [Design](docs/DESIGN.md) · [Contributing](CONTRIBUTING.md) · [简体中文入口](README.zh-CN.md)

---

> **Delivery Policy**: Ship usable vertical slices milestone by milestone without letting unverified shared-file write windows stall launch-time value. **`v0.1`** sets its required release gate on **safe launching and honest explanation for Pi & Codex**, while admitting shared native-file writes independently per `host@version x target`. Every milestone defines **planned acceptance commands** to ship with its implementation. Missing host binaries, OS tracers, multiplexers, headless Neovim, or skipped tests keep the corresponding capability strictly `unverified` (logging `BLOCKED`, never `PASS`).

## Horizon Overview

| Release | Focus | Primary Deliverables |
| --- | --- | --- |
| **[v0.1](#v01--3-layer-config-core-pi--codex-launch--t3-code-shims)** | Safely launch Pi & Codex under 3-layer config/visibility and explain what won | 3-tier config + copy-safe grants & final-state auth gate, `check`/`doctor`/`init`, Pi & Codex launch shims (`export-bin`, `sheba-pi`, `sheba-codex`, profile shims), capability-gated native sync |
| **[v0.2](#v02--unified-skill--mcp--rule-dsh--agy--bundled-workflow-skills)** | Complete 4-host coverage, unified revocable resources, ergonomic onboarding & workflow skills | Unified `skill`/`mcp`/`rule` + revocable private projection + byte footprints + flat presets, `dsh` & `agy` adapters + shims, `import --dry-run`, `model set`, static `completion`, bundled skills |
| **[v0.3](#v03--pluggable-multiplexer-bridge--neovim-ai-diff-review-interface)** | Bridge agents and developers through a fast, AI-operable multiplexer and custom Neovim diff review plugin | Multiplexer selection rubric & benchmark, `MuxAdapter` (`rex` & `tmux` first-class; `zellij` slot), `ReviewBridge v1` contract (`sheba mux`, `sheba review`) |
| **[v0.4](#v04--shebanvim-interactive-management-frontend)** | Rich visual management inside Neovim consuming the same CLI read/error model | `sheba.nvim` (`0.10+`) modular UI frontend over `sheba --json` for configs, models, plugins, resources, visibility, shims, and review launch |
| **[Future](#future--team-ci-pinned-skills-additional-backends--hardening)** | Exploratory candidates (possible future support, not yet committed) | Uncommitted candidates: `check --ci`, `skill add <repo>@<sha>`, `zellij` / `herdr-core`, worktree-mux binding, named proxies, `prompt`/`hook`/`subagent`, experimental OSC 7501, external secret-manager integration (for example, `op run`-style injection) & OS hardening |

**v0.3 supplement** · [Daily presets](docs/daily-presets.md) admits the reversible Pi Lite r1 manual terminal setup for the pinned Linux x86_64 Pi 1.10.0 standalone with Guardrails 0.24.2. [Smart approval for Pi and DSH](docs/daily-presets.md#4-smart-approval-for-pi-and-dsh) has separate opt-in and acceptance tests per host. DSH requires a qualified stable native release first. The v0.3 release gate and v0.4 scope stay unchanged.

---

## v0.1 · 3-Layer Config Core, Pi & Codex Launch & T3 Code Shims

- **Release Gate**: Safely launch **Pi** and **Codex** under 3-layer config + visibility/grants, export T3-Code-callable launchers, and honestly explain what configuration won and why — **never letting an unverified shared-file write window stall the `v0.1` launch workflow**.
- **Required Deliverables (Release Gate)**:
  - **3-Layer Config, Copy-Safe Grants & Final-State Authorization**: Merge Git-synced `global/config.toml` (supporting portable `model_templates -> providers -> host compat` separation), `0600` machine-local `host.toml` (defaults + private per-clone overrides), `<worktree>/sheba.toml`, profile, and CLI args, then enforce visibility & grants (`public` / `granted-projects` [fail-closed default for private items] / `project-opt-in`) on the **final effective selection and final host `cwd`/args**. Bind grants to `clone-id` + verified Git `common-dir` `(realpath, st_dev, st_ino)` + worktree reverse `gitdir` back-pointer verification (explaining clearly that a copied linked worktree requires proper Git worktree registration before `sheba grant`).
  - **Day-1 Diagnostics & Scaffolding (`sheba check`, `sheba doctor`, `sheba init`)**: Zero-config read-only `check [--json]` (and identical read-model alias `doctor [--json]`, zero disk writes, zero lock files) showing `Declared`, `On-Disk` + zero-secret readiness (missing URL / `env_var` presence only; native OAuth kept `unverified`), `Runtime Observed` (`--evidence -`), blocker reasons, and **one executable next action**. `sheba init` creates only minimal public project declarations while preserving any existing file untouched.
  - **T3 Code Exported Launchers (`sheba export-bin` + `_launch`)**: Generate default host shims (`sheba-pi`, `sheba-codex`) and named profile shims (`pi-corp`, `codex-fast`) in `~/.local/share/sheba/bin`, printing copy-ready absolute paths for T3 Code. Enforce pre-write collision checks (`exit 2`), SHA-256 digest ownership in `v1/shims.json` (`exit 4`), `--dry-run`/`--prune`, recursion guard, minimal-env probe passthrough (`--version`/`--help`) before grant checks, inherited caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`) while stripping any unauthorized `host.toml`-declared `granted-projects` `env_var`s, subcommand-aware launch args (including Pi `PI_OFFLINE=1`, `--mode rpc` + zero extra stdout, launch-time plugin/extension toggling; Codex `app-server` strictly `public`-only in both Sheba-managed env bindings AND discoverable Sheba resources on default shim and fail-closed `exit 4` on ungated `granted-projects` profiles without unsupported `--profile`), and clean `os.execve` handoff.
- **Capability-Gated Deliverables (Admitted Independently per `host@version x target`)**:
  - **Safe Shared Native-File Sync (`claim`, `release`, `sync`, `recover`)**: Shared mutable native host files (e.g., `.pi/settings.json`) unlock writes ONLY when both version-level `L2` write-window proof AND per-operation window verification + in-lock re-read pass. Any unverified target delivers read-only redacted diffs + native command guidance without blocking `v0.1`. Every target advertising writes MUST pass the complete 3-way `(B, C, D)` drift matrix, credential-reference projection guard, byte-preserving JSON edits, ledger-only `claim`/`release` (blocked by `pending`), multi-instance endpoint mismatch guard, and 4-boundary crash + 3-rule `recover`.
- **Out of scope**: `dsh` and `agy` adapters, unified `skill`/`mcp`/`rule` projection, `import --dry-run`, `model set`, static `completion`, bundled workflow skills, `MuxAdapter`, `ReviewBridge`, `sheba.nvim`, `sheba check --ci`.
- **Exit gate**:
  ```sh
  # Required v0.1 release gate (config/visibility, shims, secret boundary, isolated Pi & Codex launch/plugin-toggle)
  uv run --frozen --offline pytest -q tests/test_config_visibility.py tests/test_shims.py tests/test_secret_boundary.py tests/test_host_evidence.py::test_pi_v01_launch tests/test_host_evidence.py::test_codex_v01_launch

  # Required additionally per host@version x target advertising native-file writes
  # (select each declared write target's own L2 test, e.g. test_pi_settings_write_window; one target never vouches for another)
  uv run --frozen --offline pytest -q tests/test_sync_recover.py tests/test_host_evidence.py::test_<host>_<target>_write_window
  ```
  - Two-phase resolution and Final-State Authorization Gate (including final `--cwd`/`-C`) pass; a registered linked worktree shares a grant while **both** a copied main `.git` clone AND a copied linked worktree (`cp -a wt1 wt1_copy`) are denied (`exit 4`) with actionable recovery guidance; privilege-escalation inputs exit `2`; zero-config `sheba check`/`doctor` makes zero disk writes and creates zero lock files; `sheba init` preserves existing files.
  - Shim suite verifies collision rejection (`exit 2`), hand-edited/foreign shim preservation via `v1/shims.json` SHA-256 digests (`exit 4`), minimal-env `--version`/`--help` passthrough from ungranted directories, Pi `--mode rpc` + extension args + synthetic `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` env delivery + zero-extra-stdout handshake, recursion-loop blocking, and Codex `app-server` fail-closed behavior (`codex-corp app-server` exits `4` without per-thread workspace gating; with a synthetic `host.toml` `granted-projects` private `env_var` pre-set in the parent env, authorized clone A and unauthorized clone B sequentially entering the **same started `sheba-codex app-server` instance** observe strictly `public`-only configs/resources and never receive the stripped private `env_var`).
  - Isolated `L2` evidence passes for pinned Pi and Codex versions — including **both enabling and disabling a plugin/extension** via verified launch args / isolated profiles — and dual-layer zero-secret-open (`execve`-bounded audit hook + OS tracer + positive control) passes.
  - For every target advertising native writes, `tests/test_sync_recover.py` and its per-target `L2` write-window check pass completely; targets without that proof stay read-only.

---

## v0.2 · Unified `skill` / `mcp` / `rule`, `dsh` & `agy` & Bundled Workflow Skills

**Release gate: BLOCKED.** Pi managed MCP, authenticated AGY selection, and native DSH remain unverified.

| Host | Current pin | Evidence and shared writes |
| --- | --- | --- |
| Pi | `1.10.0` | Standalone and RPC skills and rules, plus the `.pi/settings.json` write window, are `PASS` / `passed`. Managed MCP is `unverified` and exits `4`. Pi Lite r1 manual is qualified on Linux x86_64 with Guardrails `0.24.2`. |
| Codex | `0.179.0` | All eight standalone and `app-server` resource probes are `PASS` / `passed`. Shared `config.toml` is unadmitted. |
| AGY | `1.6.2` | Unauthenticated terminal, MCP and plugin inventory, and ACP protocol 1 probes are `PASS`. Authenticated selection is `BLOCKED` / `unverified`. Both shared write targets are unadmitted. |
| DSH | — | `BLOCKED` / `unverified`. Native TUI and Web integration are deferred. |

- **Goal**: Expand Sheba into a unified 4-host control plane managing `skill`, `mcp`, and `rule` resources consistently with revocable private isolation, smoother daily onboarding/editing UX, and reusable multi-model workflow skills.
- **Deliverables**:
  - **Unified Resource Registry, Revocable Projection, Flat Presets & Honest Footprints**: Canonical `skill` / `mcp` / `rule` definitions across Global / Machine-Local / Project layers with visibility & per-host filtering (`hosts = [...]`). Project `public` resources safely to host-native paths; project `granted-projects` private resources **only** into non-Git, grant-scoped revocable directories cleaned up on `sheba grant --revoke` / `sync` (documenting honestly that revocation governs subsequent launches/discovery, not already-running host memory). Support flat presets via profile resource-ID lists (authorized item-by-item), separate byte-footprint reporting (`rule_bytes`, `skill_index_bytes`, `skill_body_bytes`, with dynamic MCP tool schemas marked `unknown`), and `LICENSE`-preserving safe skill collection.
  - **`dsh` & `agy` Host Adapters**: Empirically probe and pin `dsh` and `agy` versions (`L2`), add config / default model / plugin / resource management, and export `sheba-dsh`, `sheba-agy`, and named profile shims via `sheba export-bin`.
  - **Ergonomic CLI Helpers**: Read-only `sheba import [--host ...] --dry-run` (proposing sanitized TOML from known-safe native fields without opening `auth.json`), `sheba model set --scope project` (editing only explicit `<worktree>/sheba.toml` declarations with next-launch preview), and zero-side-effect static `sheba completion zsh|bash|fish` (public commands & flags only).
  - **Bundled Workflow Skills (`skills/`)**: Ship first-party reusable skills (`multi-model-collab`, `adversarial-review`, initial `ai-diff-review` spec) with preserved `LICENSE`/`NOTICE` attribution support, installable and toggleable through Sheba's `skill` manager.
- **Out of scope**: Automatic import write-back, nested bundle algebra, fabricated token/billing estimates, external third-party curated skills (deferred pending upstream selection and license vetting; `LICENSE*`/`NOTICE*` preservation ships in `v0.2`), terminal multiplexer operations (`sheba mux`), live Neovim `ReviewBridge` execution, `sheba.nvim`, `sheba check --ci`.
- **Exit gate**:
  ```sh
  uv run --frozen --offline pytest -q tests/test_config_visibility.py tests/test_shims.py tests/test_resources.py tests/test_sync_recover.py tests/test_secret_boundary.py tests/test_host_evidence.py
  ```
  - Full revocation lifecycle passes: **grant repo A -> enable private `skill`/`mcp`/`rule` -> revoke grant -> launch/check repo A and repo B**, proving neither discovers stale private resources and zero private content is written to Git-tracked (`AGENTS.md`) or shared multi-project host files.
  - Per **`host x resource`** matrix records `projected`, `enumerated`, and `selected` separately across pinned isolated `Pi`, `Codex`, `dsh`, and `agy` (`L2`), with zero credential/session opens prior to `execve`.
  - Flat profile presets, honest byte footprints (`unknown` for dynamic MCP schemas), `LICENSE`-preserving safe skill collection, `import --dry-run`, `model set --scope project`, and static `completion` all pass `L0`/`L1`.

---

## v0.3 · Pluggable Multiplexer Bridge & Neovim AI Diff Review Interface

- **Goal**: Enable AI agents and CLI workflows to open panes/windows, inspect files/diffs in Neovim, run visible interactive terminal commands, and integrate cleanly with a new custom Neovim AI diff review plugin.
- **Deliverables**:
  - **Multiplexer Selection Evaluation**: Execute and record a reproducible local evaluation comparing `rex`, `tmux`, `zellij`, and `herdr-core` (`hc`) on **AI operability**, **pane/editor latency & throughput**, **idle/active CPU & RAM overhead** (including headless/SSH Linux), and **portability / remote-access / no-`sudo` ergonomics** (see [Multiplexer Selection Evaluation](specs/003-v03-mux-review/mux-evaluation.md)).
  - **Pluggable `MuxAdapter` (`rex` & `tmux` dual first-class)**: Ship `sheba mux status`, `sheba mux open <file[:line[:col]]>`, and `sheba mux run -- <cmd...>` with both **`rex`** (preferred cross-device / Tailscale-capable backend via local private Unix socket, literal argv via the local control API or CLI, separate CLI/server version pinning, and Tailscale kept strictly user/Rex-owned) and **`tmux`** (universal open-source / pure-SSH baseline) behind a strict `MuxAdapter` interface with explicit backend selection (zero silent fallback), a reserved compliance slot for `zellij`, and backend-neutral mock compliance.
  - **AI Diff Review Interface (`ReviewBridge v1`)**: Implement `sheba review [range|path] [--annotations <json>] [--wait --json]`, host-local Neovim execution (never client-side `rex open`), atomic `ReviewRequest v1` / `ReviewResult v1` I/O inside `0700` runtime dirs, injection-free `nvim -c 'lua ...' --` + `vim.env` plugin invocation hooks (Lua module / Ex command / `argv_template`), strict result validation (`schema_version`, `session_id`, safe-open path), deterministic `closed_without_result` handling on clean host-editor exit (unaffected by remote client disconnects), and wire the bundled `ai-diff-review` skill to it.
- **Out of scope**: Full `sheba.nvim` configuration management UI (`v0.4`), Sheba-managed Tailscale pairing/auth/keys, implementing production `zellij` or `herdr-core` backends unless chosen as follow-ups, `sheba check --ci`.
- **Exit gate**:
  ```sh
  uv run --frozen --offline pytest -q tests/test_mux_review.py tests/test_secret_boundary.py
  ```
  - `MuxAdapter` compliance suite passes against both an isolated foreground `rex` server (pinned CLI/server versions on a private Unix socket, session-restore and client-autostart disabled, offline/no-account/no-`sudo`) and an isolated real `tmux` server (`L2`), and verifies the reserved `zellij` backend slot plus backend-neutral mock compliance across all seven adapter operations (`L0`) — covering explicit backend selection (no silent fallback), quoted/`|` `argv` safety, distinct child-exit vs. spawn-failure vs. disconnect reporting, zero backend-flag leakage, and zero shell-injection vectors (missing `rex`/`tmux`/`nvim` reports `BLOCKED`, never `PASS`).
  - Headless Neovim `L2` tests cover all three core `ReviewBridge v1` cases using the host-local `nvim -c 'lua ...' --` invocation contract: (1) runtime directory path containing quotes and `|` characters verifying the plugin's `open(...)` entrypoint (and Ex command hook) is **actually invoked** with the exact request path and zero code injection, (2) normal `submitted` atomic round-trip with schema/`session_id` validation (plus corrupt/mismatched rejection `exit 6`), and (3) clean host-editor exit without writing a result file (`exit 0` with `status: "cancelled"`, `reason: "closed_without_result"`, distinct from remote client disconnects).
  - Selection evaluation records measured Linux results for `rex` and `tmux`. Live evaluation of `zellij` and `herdr-core` remains `BLOCKED` / `unverified`.

---

### v0.3.1 Day-0 onboarding

The standard starter kit supplies a `clean` and a `daily` profile for Pi, Codex, and AGY. `bootstrap` initializes trusted layers and publishes their default and named launchers after preview. DSH export requires `--include-unverified`. Safe `import --apply` adds verified binding definitions without granting project access.

Managed AGY standalone isolation, live T3 Code selection, and Pi daily Guardrails integration have separate verification gates. The manual v0.1 walkthrough and the Pi Lite r1 workflow remain available.

#### v0.3.1 shared launch surfaces

PR 2 delivers `sheba run`, shared terminal and T3 Code launchers, read-only surface and instance previews, and v1 plugin and resource surface limits. Codex app-server and AGY ACP use dedicated public mappings. Pi RPC approval belongs to the client and stays unverified by Sheba. The existing Pi Lite r1 qualification applies to its separate manual terminal contract.

The L2 surface cases in [the host evidence suite](tests/test_host_evidence.py) use pinned artifacts, disposable HOME and XDG roots, and a non-root Linux network namespace with loopback as its only interface. The test runner supplies the binary and SHA-256 through the host's `SHEBA_TEST_*_BIN` and `SHEBA_TEST_*_EXPECTED_SHA256` variables. Cases that require unavailable pins or isolation are `BLOCKED / unverified`.

The isolated PR 2 run observed Pi 1.10.0 launch, terminal, RPC, print, and authorization cases plus the Pi Lite r1 export regression. AGY 1.6.2 reached protocol 1 and the unauthenticated gates. Native plugin inventory verified the rendered toggles, and authenticated selection stays `unverified`. The Codex 0.179.0 matrix is `BLOCKED / unverified` until a permitted pinned binary is available.

PR 3 adds Pi Daily skills, guidance, prompt templates, `grep`, `find`, `ls`, `codemode` and a terminal footer. [Optional offline Guardrails](docs/daily-presets.md#8-pi-daily-offline-guardrails) covers the pinned Linux x86_64 Pi 1.10.0 standalone terminal. Native L2 tests cover direct calls in all four footer and codemode configurations and nested calls in the two with codemode enabled. RPC and headless launches skip the Daily approval extension.

PR 4 covers Codex stable homes, further AGY verification, and real T3 Code continuity through first use, cancellation, replacement, resume and restarts. Real T3 Code L3 remains `NOT RUN` / `unverified`. The isolated pinned-host tests alone cannot complete the release gates.

## v0.4 · `sheba.nvim` Interactive Management Frontend

- **Goal**: Provide a fast, modular, interactive management UI inside Neovim (`0.10+`) over the `sheba` CLI consuming the exact same JSON capability & error model so developers can inspect and manage all Sheba resources without leaving their editor.
- **Deliverables**:
  - **`clients/nvim/` (`sheba.nvim`)**: Thin Lua client over `sheba --json` with modular Neovim UI views for:
    - 3-layer effective config, readiness & provenance inspection (`Global` / `Machine` / `Project`);
    - Default model, profile, and plugin switching across `Pi`, `Codex`, `dsh`, and `agy`;
    - Unified `skill` / `mcp` / `rule` toggling, visibility badges, byte footprints, and explicit `grant`/`sync` confirmation flows;
    - T3 Code shim dashboard (`export-bin` preview, digest/freshness status);
    - In-process `ReviewBridge v1` handoff to the custom Neovim AI diff review plugin;
    - `:checkhealth sheba` integration.
- **Out of scope**: Re-implementing config merge, visibility checks, or host file writes in Lua; standalone fullscreen non-Neovim TUI.
- **Exit gate**:
  ```sh
  uv run --frozen --offline pytest -q tests/test_nvim_client.py tests/test_config_visibility.py tests/test_secret_boundary.py
  ```
  - Headless Neovim `0.10+` suite verifies JSON decoding against the live CLI capability/error schema, view state transitions, explicit confirmation before CLI mutations, `:checkhealth sheba`, and zero direct writes to `host.toml` or native host configs from Lua.

---

## Future · Team CI, Pinned Skills, Additional Backends & Hardening

> **Status**: **Possible future support — not yet committed.** The items below are tentative post-`v0.4` candidates collected from ecosystem benchmarks and design discussions. None are guaranteed or scheduled yet; any promoted item must receive an explicit milestone and standalone acceptance gate.

### Near-Term Candidates (Possible, Uncommitted)
- **Team CI (`sheba check --ci --json`)**: Repo-only isolation mode ignoring user `HOME`/`host.toml`/`v1/ledger.json` so the same commit yields identical JSON and exit codes (`0` pass, `1` policy/drift/missing evidence, `2` invalid declaration) across clean and dirty `HOME`s.
- **Pinned External Skills (`sheba skill add <repo>@<full-sha>`)**: Fetch external `SKILL.md` packages pinned to an explicit full Git commit SHA, recording source URL, SHA, content digest, and preserved `LICENSE` for offline reproducibility; **fetch and enable stay strictly separate** (zero auto-execution of remote skills).

### Exploratory Candidates (Possible, Uncommitted — Require Empirical Evidence)
- **Additional Multiplexer Backends & Worktree-Mux Binding**: Production `zellij` (or `herdr-core`) `MuxAdapter` implementations guided by the `v0.3` benchmark, plus optional mapping from display-only project aliases (never replacing grant identity) to specific mux windows/panes.
- **Machine-Local Named Proxy Profiles (`[proxies.<name>]`)**: Opt-in named HTTP(S) proxy selection with strict URL validation (no DNS/auth echo), consistent uppercase/lowercase `HTTP_PROXY`/`http_proxy`/`NO_PROXY` handling, and zero silent proxy fallback.
- **Additional Configurable Resources**: Static prompt templates (`prompt`) first; executable `hook` and `subagent` abstractions only after host trigger timing and permission-inheritance behavior are empirically verified.
- **Experimental Agent-State Signaling (OSC 7501)**: Display-only pane status indicator (`working` / `waiting` / `done`) — never driving authorization or proving task completion.
- **Additional Hosts & Cross-OS Cold Install**: Optional adapters (e.g., Claude Code, OpenCode) and verified clean cold-install matrices across Linux & macOS.
- **OS Hardening, External Secret Backends & Structured Usage Views**: Linux `openat2` / `STATX_MNT_ID`, FD-bound ACLs, `setgid`/`fchown`, power-loss `fsync` proofs; a separate launch integration for external secret managers (`1Password`/`pass`/`age`); and read-only usage views consuming **only user-supplied structured stats** (explicitly rejecting session-transcript scanning, guessed billing/tokens, automatic import write-back, auto-executing remote skills, or resident workbench daemons).
