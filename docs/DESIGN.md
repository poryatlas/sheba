# Sheba — Top-Level Design

[README](../README.md) · [Roadmap](../ROADMAP.md) · [Contributing](../CONTRIBUTING.md) · [Security](../SECURITY.md)

---

## 1. Vision, Product Form & Boundaries

**Sheba** is a standalone, offline-first **configuration, resource, and workbench control plane** for developers running local Coding Agents (**Pi**, **Codex CLI**, **dsh**, and **agy**) across multiple repositories, Git worktrees, and no-`sudo` workstations — from both **direct terminals** and **orchestrators** (such as **T3 Code**).

### What Sheba Manages
1. **Multi-Host Config, Default Models & Plugins**: Manage effective configurations, default models, named profiles, and plugins/extensions across **Pi**, **Codex** (`v0.1`), **dsh**, and **agy** (`v0.2`).
2. **Three-Tier Configuration & Visibility Control**: Combine **Git-synced Global defaults**, **Machine-Local private bindings (`host.toml`, `0600`)**, and **Project declarations (`sheba.toml`)** under explicit visibility and grant policies.
3. **T3 Code Exported Launchers (`sheba export-bin`)**: Export lightweight executable shims — both default host entries (`sheba-pi`, `sheba-codex`, and `sheba-agy`) and named profile entries (`pi-corp`, `codex-fast`) — so T3 Code and terminal scripts launch unmodified native hosts with Sheba-resolved settings. The reserved `sheba-dsh` launcher requires `--include-unverified` while DSH remains unverified.
4. **Unified Agent Resources (`skill`, `mcp`, `rule`) & Bundled Workflow Skills (`v0.2`)**: Maintain one canonical registry of skills, MCP servers, and rules projected to each host's native or grant-scoped paths, plus bundled reusable workflow skills (e.g., multi-model collaboration, adversarial review, AI diff review).
5. **Pluggable Terminal Multiplexer Bridge (`MuxAdapter`) & AI Diff Review Contract (`ReviewBridge`, `v0.3`)**: Open panes/windows on demand to view files/diffs in Neovim, run visible interactive commands, or hand off structured diff context to a dedicated Neovim AI review plugin.
6. **Neovim Interactive Management Frontend (`sheba.nvim`, `v0.4`)**: Provide a modular Neovim `0.10+` Lua client built over `sheba --json` for visual management of 3-layer configs, models, plugins, `skill`/`mcp`/`rule`, visibility, T3 shims, and AI diff reviews.

### Product Form & Hard Boundaries
- **Headless Python 3.12+ CLI Core (`sheba`)**: Stdlib-first (`tomllib`, pure-Python safe editors, `dir_fd` I/O), packaged as a prebuilt wheel installable without `sudo` via `uv` (`--no-build`). All business logic, policy checks, safe file I/O, and drift control live in the CLI — `sheba.nvim` and shims are thin clients.
- **Unmodified Native Hosts**: Hosts and orchestrators keep owning model execution, OAuth logins, sessions, package managers, and trust prompts. Sheba never patches host binaries and never equates another tool's trust decision (`mise trust`, `direnv allow`) with a Sheba private-resource `grant`.
- **No Standalone Fullscreen TUI**: Interactive visual management lives in `sheba.nvim` (`v0.4`) using native Neovim UI components; CLI commands stay scriptable and composable (`--json` on read/plan commands).
- **Zero Plaintext Secrets in Git or Shims**: Global Git layers, project `sheba.toml`, and exported shim wrappers never store API keys, OAuth tokens, or private credential files.

---

## 2. Three-Tier Configuration & Visibility Model

Sheba resolves effective state from three explicit layers, from broadest to most specific:

| Layer | Location | Git-Tracked | Permitted Contents | Forbidden Contents |
| --- | --- | --- | --- | --- |
| **1. Global (`global`)** | `$XDG_CONFIG_HOME/sheba/global/` (or `SHEBA_GLOBAL_DIR` / `host.toml` path) | Yes (user/team dotfiles repo) | Portable host defaults, named profiles, public plugin manifests, canonical `skills/`, `mcps/`, `rules/` definitions, default visibility metadata. | Plaintext API keys/tokens, private internal gateway URLs, machine-specific absolute paths, credential files. |
| **2. Machine-Local (`machine`)** | `$XDG_CONFIG_HOME/sheba/host.toml` (`0600` in `0700` dir) | **Never** | Native host binary paths, instance roots (`PI_CODING_AGENT_DIR`, `CODEX_HOME`, `dsh`/`agy` roots), private provider endpoints (`base_url`, `allowed_origins`, `env_var` name only), local plugins/MCPs/skills, visibility overrides, clone `grants`, private per-clone overrides, mux/review-plugin settings. | Plaintext API keys (`exit 2`), session transcripts, OAuth tokens. |
| **3. Project (`project`)** | `<worktree>/sheba.toml` | Yes (repo-tracked) | Default model/profile IDs, enabled/disabled plugin/skill/mcp/rule IDs, repo-local `skills/` or `rules/` relative paths strictly inside `<worktree>`. | Raw `base_url`, `env_var`, credentials, host binary paths, executable commands, `..` path escapes, or self-granted private visibility (`exit 2`). |

### Visibility, Copy-Safe Clone Grants & Two-Phase Resolution
Every configurable item — **provider/model binding**, **plugin/extension**, **`skill`**, **`mcp`**, and **`rule`** — carries a visibility policy and optional host filter (`hosts = ["pi", "codex", "dsh", "agy"]`):

- **`public`**: Available to all projects on the machine unless disabled by `<worktree>/sheba.toml`, machine per-clone override, or `hosts`.
- **`granted-projects`** (**default when omitted for any machine-private provider, MCP, plugin, or resource**): Invisible and blocked (`exit 4`) until explicitly authorized via `sheba grant`.
- **`project-opt-in`**: Available only when explicitly enabled in `<worktree>/sheba.toml`, machine per-clone override, or the active profile — AND permitted by host/grant policy.

**Copy-Safe Clone & Worktree Identity**: Each grant record in `host.toml` (`0600`) binds a `clone-id` (created in Git `common-dir` on first `sheba grant`) **together with** the verified canonical Git `common-dir` identity (`realpath`, `st_dev`, `st_ino`) **and** worktree registration back-pointer verification:
- **Main worktree**: `<worktree>/.git` must be the granted `common-dir` directory itself.
- **Linked worktree**: `<worktree>/.git` must point to `<common-dir>/worktrees/<name>`, whose reverse pointer file `<common-dir>/worktrees/<name>/gitdir` must resolve canonically back to `<worktree>/.git`.
Registered linked worktrees therefore share the clone grant automatically, while both a copied main clone (`cp -a repoA repoB`) AND a copied linked worktree (`cp -a wt1 wt1_copy`, whose copied `.git` file still points to the original admin dir) fail closed (`exit 4`). **Recovery**: for a copied main clone, run `sheba grant` explicitly; for a copied linked worktree whose reverse `gitdir` pointer still points elsewhere, re-running `sheba grant` alone cannot satisfy the contract — first create a valid registered Git worktree (or standalone clone) and then run `sheba grant`.

**Two-Phase Resolution (Preferences vs. Mandatory Policy Gate)**:
1. **Phase 1 — Preference Merge & Provenance**: Resolve desired values in order:
   `Global defaults` -> `Machine-Local defaults` -> `Project (<worktree>/sheba.toml)` -> `Machine-Local private per-clone overrides` -> `Selected Profile` -> `Explicit CLI args` (honoring `arg_precedence`: `"caller-wins"` default, or `"profile-wins"` when a profile intentionally pins a setting). Every field keeps its source layer. Portable model declarations separate **model capability templates** (`remote_id`, context/output caps, reasoning levels), **provider routes** (`protocol`, `auth_kind`, endpoint/env ref), and **per-host `native` compatibility maps** (preserving adapter-specific semantics such as disabled thinking levels).
2. **Phase 2 — Final-State Authorization Gate (Runs Last)**: Before emitting any credential `env_var`, projecting resources, or mutating disk, evaluate the **final effective selection** — including the **final `cwd` and arguments the host will actually use** (e.g., explicit `--cwd` / `-C` overrides, verified `common-dir` + worktree back-pointer grant, host, provider/endpoint, plugins, skills, mcps, rules, and transitive dependencies) — against `host.toml` visibility, grants, and endpoint locks. Any unauthorized `granted-projects` item fails closed (`exit 4`); any cross-layer privilege violation fails closed (`exit 2`).

**Zero-Config Degraded Mode & Day-1 Ergonomics**:
- When no `global/`, `host.toml`, or `sheba.toml` exists yet, `sheba check [--json]` (and its read-only alias `sheba doctor`) still runs read-only against native host files with `declared: null`, zero disk writes, zero lock-file creation, and **one executable next action**.
- `sheba init` scaffolds only minimal public project declarations (preserving any existing file untouched).
- `v0.2` adds read-only `sheba import [--host ...] --dry-run` (proposing sanitized TOML from known-safe native fields without opening `auth.json`), `sheba model set --scope project` (updating only explicit `<worktree>/sheba.toml` declarations with next-launch preview), and zero-side-effect static `sheba completion` (public commands & flags only).

---

## 3. Host Adapters & T3 Code Launcher Shims

### 3.1 Host Adapter Contract (`HostAdapter`)
Each target host is implemented behind a version-aware `HostAdapter` interface rather than hardcoded guesses:

| Host | Current pin | Verified scope and boundaries |
| --- | --- | --- |
| **Pi** | `1.10.0` | Standalone and RPC skill and rule probes and the `.pi/settings.json` write window are `PASS` / `passed`. Managed MCP is `unverified` and exits `4`. Pi Lite r1 manual is qualified on Linux x86_64 with Guardrails `0.24.2`. |
| **Codex CLI** | `0.179.0` | All eight standalone and `app-server` resource probes are `PASS` / `passed`. The shim preserves isolated state roots and CLI `-c` overrides, and refuses `--profile` on `app-server`. Reused processes receive public resources only. Shared `config.toml` is unadmitted. |
| **AGY** | `1.6.2` | Unauthenticated terminal, MCP and plugin inventory, and ACP protocol 1 probes are `PASS`. Authenticated selection is `BLOCKED` / `unverified`. Both `user_mcp_config` and `user_plugins` are unadmitted. |
| **DSH** | — | `BLOCKED` / `unverified`. Native TUI and Web integration are deferred. |

AGY standalone adds `--no-server` to use the embedded server. The shim rejects shared-server, hub, remote and directory overrides. ACP uses public-only inputs with an isolated `--gemini-dir`, a relative `--app-data-dir`, and `--include-default-customizations=false`. Native plugin references accept a bare name or `name@marketplace`. A bare toggle can affect qualified entries that lack their own toggle. Qualified entries use their exact identity.

Pi `0.85.1`, Codex `0.172.0` and `0.174.0`, and AGY `1.5.25` and `1.6.1` are historical evidence. See the [current release gate](../ROADMAP.md#v02--unified-skill--mcp--rule-dsh--agy--bundled-workflow-skills).

Each adapter explicitly declares its verified capability map per pinned `host@version`:
`launch_projection`, `subcommand_matrix`, `config_observe`, `plugin_manage`, `resource_project` (`skill`/`mcp`/`rule`), and `write_window_verified`. Any unverified capability stays strictly `unverified` (never silently mutated).

### 3.2 T3 Code Exported Launchers (`sheba export-bin`) & Invocation Topologies
Use the same exported executable for a terminal and for its matching T3 Code driver. For example, use `pi-daily --mode rpc`, `codex-daily app-server`, or `agy-daily acp --stdio` with the corresponding driver. `sheba run [pi|codex|agy] [--profile NAME] [--instance ID] [-- HOST_ARGS...]` uses the same launch logic and can run before export. The first independent `--` separates Sheba's selectors from native arguments. With no host, the effective configuration selects it. The public profile options expand `clean` and `daily` to the selected host's standard profile when present. `--instance` selects an existing instance ID and remains subject to profile precedence and grants.

The launcher classifies each request using the host arguments, terminal descriptors and process reuse boundary. Pi RPC and headless modes exclude TUI-only components even under a PTY and skip the Daily Guardrails cache and source checks. RPC approval belongs to the client (`rpc-client`) and remains `unverified`.

The policy 4 Guardrails tree is exclusive to the [optional offline Guardrails](daily-presets.md#8-pi-daily-offline-guardrails) for Sheba-managed `pi-daily` on `terminal-tui`. Bootstrap verifies the entire pinned 283-file Guardrails 0.24.2 source tree before deriving the new object in memory. The derivation filters exports in two dependency index files and adjusts three UI files for shorter terminals. In Add policy, Enter on the Review step adds the policy to the current Settings draft and opens its editor. The native Settings panel owns Ctrl+S and saves all dirty scopes. The extension entry points, approval decisions, policy defaults and licenses are unchanged. Bootstrap verifies the derived inventory and publishes it under its own digest, leaving prior objects and the Pi Lite store intact.

Qualification binds the Pi distribution, derived tree, policy revision, loader environment and exact footer and codemode selection to matching L2 evidence. Policy 4 retains the policy 2 loader and disables both filesystem caches. The launcher requires the policy 4 object and reports `source_missing` with exit 4 when it is absent. An unqualified selection reports `evidence_missing` with exit 4. The launcher rejects policy overrides and conflicting extensions and rechecks the selection before handoff. Endpoint-lock conflicts take priority and exit 2.

This qualification does not extend to caller-supplied, plugin-declared or auto-discovered copies. For example, Pi RPC filters discovered Guardrails entries and can replay allowed siblings. An explicit caller override of a filtered entry exits 4 (`unauthorized_plugin_override`). Pi Lite r1 retains its separate launcher, object store and manual terminal contract.

Codex app-server and AGY ACP resolve through their reserved dedicated public roots. Private selections fail closed at this boundary. An isolated projection may supply the public launch when resources survive filtering. If the last resource is excluded, launch falls back to the dedicated public root. Codex standalone keeps `--no-daemon`. Managed AGY standalone stays guarded.

To let **T3 Code** (and terminal scripts) consume Sheba-managed configurations without patching upstream binaries, `sheba export-bin` generates lightweight executable launchers in a Sheba-owned directory (`$XDG_DATA_HOME/sheba/bin`, default `~/.local/share/sheba/bin`):

- **Two Exported Forms**:
  1. **Default per-host launchers**: `sheba-pi`, `sheba-codex`, and `sheba-agy`. Exporting `sheba-dsh` requires `--include-unverified`.
  2. **Named profile launchers**: e.g. `pi-corp`, `codex-fast`, `dsh-review`, `agy-local` — generated from `[profiles.<name>]` (with optional `shim_name` matching `^[a-z0-9][a-z0-9._-]{0,63}$`).
- **Pre-Write Collision & Digest Ownership Guards**:
  - Before writing any file, `sheba export-bin` checks the full set of reserved default shim names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) and all configured profile `shim_name`s for duplicates/collisions (`exit 2`, zero writes on conflict).
  - Every generated shim carries a marker header (`# managed-by: sheba export-bin`), zero secrets, and its exact generated SHA-256 content digest in `$XDG_STATE_HOME/sheba/v1/shims.json`:
    ```sh
    #!/bin/sh
    # managed-by: sheba export-bin
    exec '/abs/path/to/sheba' _launch --host pi --profile corp -- "$@"
    ```
  - On refresh or `--prune`, if an existing file lacks the Sheba marker OR its on-disk SHA-256 digest differs from `v1/shims.json` (user hand-edit or foreign executable), Sheba preserves it untouched and exits `4` (conflict) unless explicitly overridden. Supports `--dry-run`, `--json`, and `--prune`, and prints exact copy-ready absolute shim paths for T3 Code provider configuration.
- **Two Launch Topologies (Per-Session vs. Reused App-Server Daemon)**:
  1. **Per-Session / Single-Worktree Hosts (e.g., direct terminal `pi`/`codex`, Pi `--mode rpc` per-thread sessions)**: Each session launches through the shim; `sheba _launch` resolves the effective launch `cwd` + profile + final-state grant check and hands off via `os.execve` with zero extra bytes on `stdout` (preserving JSON-RPC / stdio handshakes; diagnostics go only to `stderr` on error). Where supported by the pinned host, plugin/extension enable & disable and offline startup policy (e.g., Pi `PI_OFFLINE=1` and explicit resource flags) are enforced cleanly at launch time without contending on shared mutable host files.
  2. **Multi-Thread Reused Daemon Hosts (e.g., T3 Code reusing one `codex app-server` across multiple threads/repos)**: Because subsequent threads reuse the same running process over RPC with different `cwd`s without re-invoking the shim — even if the daemon was started under an isolated `CODEX_HOME` — a plain `execve` shim **cannot** prevent an unauthorized clone B from attaching to an instance already started for clone A (and Codex `0.134.0` `app-server` also rejects `--profile`).
     - **Fail-Closed Daemon Rule**: When launching a multi-thread reused daemon subcommand (such as `codex app-server`), Sheba **refuses to inject `granted-projects` private providers, credentials, endpoints, or private resources** unless per-thread workspace authorization is actively enforced on every admitted/resumed thread (either via an explicit verified workspace-gating layer or verified orchestrator-enforced workspace routing). In `v0.1` (`execve`-only shims), an unscoped `sheba-codex app-server` keeps **all Sheba-managed bindings (stripping every `host.toml` `granted-projects` `env_var`) and all discoverable Sheba configs/projected resources strictly `public`-only** across every attached repository (while still preserving unrelated caller/orchestrator runtime env), and any profile shim requiring `granted-projects` private bindings fails closed (`exit 4`) on `app-server` (while working normally on single-session `codex` invocations and per-thread Pi `--mode rpc` launches).
- **Exact `sheba _launch` Execution Order**:
  1. **Recursion Guard & Trusted Binary Resolution**: Check `SHEBA_SHIM_DEPTH` and compare the resolved native host binary's realpath + `(st_dev, st_ino)` against the export bin dir (`exit 2` on loop; `exit 5` if native binary is missing/incompatible).
  2. **Exact Metadata Probe Passthrough with Minimal Environment (Before Config/Grant Checks)**: If caller args are a standalone version/help probe (`--version`, `-V`, `--help`, `-h`, or adapter-declared version probes), immediately `os.execve(real_binary, argv, minimal_env)` using a fixed minimal environment (`PATH`, `HOME`, `TERM`, `TMPDIR`, and `LC_ALL=C` — no wildcard parent `LC_*`, zero ambient private credentials, zero extra stdout) so T3 Code binary discovery never fails with `exit 4` from an ungranted directory and never leaks ambient secrets.
  3. **Subcommand & Effective-`cwd` Inspection, Two-Phase Resolution & Final-State Authorization Gate**: Identify the host subcommand (e.g., `codex app-server`, `pi --mode rpc`) and the **final `cwd` the host will actually use** (accounting for explicit caller `--cwd` / `-C` flags), run Phase 1 preference merge, enforce the Fail-Closed Daemon Rule above, and run Phase 2 Final-State Authorization Gate (`exit 4` if any effective resource/provider lacks a grant or requires private injection into an ungated reused daemon).
  4. **Sanitized `os.execve` with Private-Binding Env Scrubbing**: Inherit caller/orchestrator session environment variables (preserving T3 Code session variables such as `T3_MCP_URL` and `T3_MCP_BEARER_TOKEN`), **explicitly strip from the child `env` every `env_var` declared by any `granted-projects` private provider or MCP in `host.toml` that is not authorized for the current launch** (including stripping all `granted-projects` private `env_var`s on a `public`-only reused daemon such as `sheba-codex app-server`), overlay only adapter-verified non-secret host vars and authorized already-present `env_var` mappings (never opening `auth.json` or writing secrets to disk), preserve T3/caller args (including Pi `--mode rpc` and extension/MCP flags) and adapter-verified subcommand flags, and call `os.execve(real_binary, argv, env)`.

---

### 3.3 Day-0 Setup

`bootstrap` preflights the merged Global and Machine configuration and the launcher manifest against the pinned Pi, Codex, or AGY binary. The standard kit supplies six profile launchers. A fresh bootstrap selects `daily` by default and preserves an explicit or existing profile selection. Native mode reuses the host root. Managed mode can reuse a registered public instance at its configured root and rejects private instances. For an unregistered name, it requires a safe, absent path and creates a private directory with public instance visibility. Codex app-server and AGY ACP have separate public roots. Managed AGY standalone stays unverified with an exit-4 launch guard.

When the standard Pi Daily profile creates a managed instance, the setup preview and plan digest include the initial `settings.json` preference `"quietStartup": "header"`. This instance-wide setting uses the same exclusive creation as the instance. Native roots, registered instances, custom profiles and clean-only setup retain their existing startup behavior.

That same creation path offers an interactive dark theme choice. The `bootstrap --theme` short names `lytmode`, `mocha` and `tide` map to `system/sheba-lytmode`, `system/catppuccin-mocha` and `system/sheba-tide` in `settings.json`. Bootstrap installs only the selected theme JSON and any accompanying `LICENSE.txt` notice from the distribution. Pi detects the terminal appearance, using Pi System for light mode and the selected theme for dark mode. The preference belongs to the instance, including `clean` launches that share it.

Pressing Enter selects `system`. Explicit `system` or omission in non-interactive setup leaves the theme preference unset. Existing managed instances and custom Daily profiles skip theme initialization. Native mode, other hosts and `clean` reject `bootstrap --theme`. Native Pi’s invocation flags `--theme PATH --use-theme NAME` are passed after `sheba run … --`.

`import --apply` consumes structured, verified native bindings. It reuses matching trusted public routes and writes newly classified gateways to Machine with `granted-projects` visibility and normalized allowed origins. Defaults, plugins, MCP commands, trust, and grants stay outside the automatic write set.

Both commands preview additive edits and support digest confirmation. Apply rebuilds the plan under the state lock and Machine guard, checks file ownership and drift, and compensates completed writes in reverse order on catchable failures. Bootstrap publishes shims under the same state lock.

## 4. Unified Resources (`skill`, `mcp`, `rule`) & Bundled Workflow Skills (`v0.2`)

### Canonical Resource Model & Revocable Projection Isolation
Sheba models **`skill`**, **`mcp`**, and **`rule`** under one canonical, visibility-aware registry (`id`, `kind`, `source_layer`, `visibility`, `hosts`):

- **`skill`**: Reusable instruction/script bundles (`SKILL.md` folder convention, e.g., `.agents/skills/<id>/` or host-native skill directories).
- **`mcp`**: Declarative MCP server specifications (`transport`, `command`/`args` or endpoint ref, `env_var` references only — never plaintext tokens).
- **`rule`**: Reusable policy/instruction snippets projected into host instruction surfaces (`AGENTS.md` or host-specific rule files).

Trusted v1 plugin, skill, MCP and rule declarations can specify `surfaces`. An omitted field retains the applicable existing capability. A declared mask must be a non-empty list of valid surface IDs. An empty list is rejected with `invalid_component_surfaces` (exit 2). A higher layer can narrow a lower-layer limit. Host constraints and authorization still apply before excluded bodies and credentials are resolved.

**Private Projection Lifetime, Revocation & Footprint Hygiene**:
- **`granted-projects` private resources MUST NEVER be written into Git-tracked repository files (`AGENTS.md`, etc.) or into shared multi-project host configs.**
- Private (`granted-projects`) skills, MCPs, and rules may ONLY be projected into **grant-scoped, non-Git, revocable directories** owned by Sheba (`$XDG_STATE_HOME/sheba/projected/<grant_scope>/...`), wired in via isolated launch-time host roots/flags (`PI_CODING_AGENT_DIR`, isolated `CODEX_HOME`, etc.).
- Running `sheba grant --revoke` (or removing a grant and running `sheba sync`) immediately removes the revoked scope's projected files inside `state.lock` so **no subsequent launch or discovery** by that repo or another repo can see stale private content. **Boundary**: revocation guarantees apply to subsequent launches and discovery; an **already-running** host process may retain previously loaded context in memory until restarted.
- Only `public` (or repo-local) resources may be projected into repo-tracked or shared native files when explicitly configured (with section boundaries and 3-way drift protection).
- **Presets & Honest Footprint Reporting**: Lightweight presets reuse profile resource-ID lists (flat expansion — no nested bundle algebra — with every expanded item authorized individually through Phase 2). `sheba check --json` reports **rule bytes**, **skill index/frontmatter bytes**, and **on-demand skill body bytes** separately, and marks dynamic MCP tool schemas as `unknown` (never fabricating token counts or billing without a matching tokenizer and host loading proof). Skill collection preserves deterministic ordering, executable bits, and per-package `LICENSE` files while rejecting symlinks, hardlinks (`st_nlink > 1`), hidden-file surprises, and path escapes.

### Bundled First-Party Workflow Skills
Shipped under `skills/` and managed via Sheba's `skill` registry:
- **`multi-model-collab`**: Multi-model orchestration and cross-check workflow across configured hosts/models (`Pi`, `Codex`, `dsh`, `agy`).
- **`adversarial-review`**: Evidence-first design and code review checklist enforcing honest status separation.
- **`ai-diff-review`**: Produces structured diff annotations (`ReviewRequest v1`) and invokes the custom Neovim AI diff review plugin via `sheba review` (`v0.3`).

The [daily presets proposal](daily-presets.md) defines reversible, machine-local preparation of flat profiles. Its proposed [Pi and DSH approval modes](daily-presets.md#4-smart-approval-for-pi-and-dsh) default to manual prompts. Model review requires separate consent for the verified worktree and review route. A clone grant alone cannot authorize disclosure. Sheba checks the launch. The host and approved extensions must enforce decisions during execution.

Only the Machine layer can set `hosts.pi.preset_binary` to an absolute path. A Pi preset uses it for planning, exact probes and normal handoff. If omitted, ordinary binary resolution applies. If configured but unavailable, the preset stops. Ordinary shims, native writes and other hosts retain their existing selection. The [standalone contract](../specs/004-v03-daily-presets/contracts/launch.md#pi-terminal-acceptance) requires a separately qualified distribution and a descriptor-based handoff.

---

## 5. Multiplexer Bridge (`MuxAdapter`) & AI Diff Review Contract (`ReviewBridge`, `v0.3`)

### 5.1 Multiplexer Selection Criteria & Pluggable `MuxAdapter`
Before locking long-term defaults or implementing secondary backends, `v0.3` evaluates **`rex`**, **`tmux`**, **`zellij`**, and **`herdr-core`** (`hc`) against four measurable criteria:

1. **AI Operability**: Deterministic, non-interactive CLI/IPC control for creating, targeting, focusing, querying, and closing panes/windows and launching commands without brittle keystroke scraping.
2. **Performance & Responsiveness**: Fast pane creation, Neovim startup handoff, and low latency under high-volume streaming output.
3. **Low Resource Overhead**: Minimal idle and active CPU/RAM usage across persistent multi-worktree sessions, including headless/SSH Linux servers without GPU/GUI dependencies.
4. **Portability, Remote Access & No-`sudo` Ergonomics**: Reliable behavior on Linux/macOS terminals, pure-SSH jumpboxes, and cross-device remote reattachment (such as Rex's built-in Tailscale/SSH client-server model).

**Implementation Strategy**:
- Ship **`rex`** (cross-device / Tailscale-capable preferred backend where installed) and **`tmux`** (universal open-source / pure-SSH baseline) as dual first-class `v0.3` **`MuxAdapter`** backends behind a strict backend interface with independent capability flags (`wait_exit_code`, `structured_capture`, `remote_server`), reserving a clean plugin slot for **`zellij`** plus backend-neutral mock compliance (zero backend-specific flags leaked above the adapter layer).
- **Explicit Backend Selection (No Silent Fallback)**: A configured backend (`host.toml` `[mux].backend` or explicit CLI `--backend`) is strictly respected — if unavailable, Sheba fails closed with actionable guidance instead of silently falling back across backends. When unset, Sheba follows the active mux session context if present or defaults deterministically to `tmux`, reporting the chosen backend and provenance in `sheba mux status`.
- **Core Operations**: `status()` (metadata-only; no scrollback reads), `open_pane(argv, cwd, split, size, title, focus)`, `open_window(argv, cwd, title, focus)`, `open_editor(path, line, col, target_mode)`, `run_visible(argv, cwd, title, wait)`, `focus(pane_id)`, `close(pane_id)`.
- **Target Ownership, Version Pinning & Remote/Tailscale Boundary**: `pane_id` binds `(backend, server_instance, session, native_id)` (mapped internally to Rex `block` IDs). `sheba mux` connects only to an explicit machine-private local Unix socket on the worktree host and authorizes strictly against that host's final `cwd` and Git worktree identity. Tailscale enablement, pairing, authentication, and keys remain 100% owned by the user and Rex (zero Sheba opens of Tailscale credentials; Sheba never auto-enables `rex server tailscale on`; attaching from another device changes display only and never transfers grants). Because Rex is proprietary and evolves rapidly, Sheba pins and records Rex CLI and Server versions separately.
- **Security & Host-Local Editor Execution**: Always pass literal `argv` lists directly through the local control API or native CLI with shell processing disabled, report child non-zero exit, spawn failure, and daemon disconnect separately, and validate target paths stay inside authorized roots. `sheba mux open` and `ReviewBridge v1` always start Neovim on the **worktree host** rather than forwarding files via client-side `rex open`.

### 5.2 Neovim AI Diff Review Plugin Interface (`ReviewBridge v1`)
To let the user author a dedicated Neovim AI diff review plugin independently or alongside Sheba, `ReviewBridge v1` defines a clean, injection-free contract:

1. **Session Request (`ReviewRequest v1` JSON)**:
   Written atomically by `sheba review` into a `0700` runtime directory (`$XDG_RUNTIME_DIR/sheba/reviews/<session_id>.request.json`, fallback `$XDG_STATE_HOME/sheba/run/reviews/`, zero secrets):
   ```json
   {
     "schema_version": 1,
     "session_id": "rev_01J...",
     "repo_root": "/abs/path/to/repo",
     "worktree_path": "/abs/path/to/worktree",
     "diff": { "mode": "range", "base_ref": "main", "head_ref": "HEAD", "paths": [] },
     "focus": { "path": "src/sheba/cli.py", "line": 42, "col": 1 },
     "annotations": [
       {
         "id": "a1",
         "path": "src/sheba/cli.py",
         "start_line": 40,
         "end_line": 48,
         "side": "new",
         "severity": "warning",
         "title": "Unchecked exit code",
         "body": "Explain the risk concisely.",
         "suggestion": null
       }
     ],
     "result_path": "/run/user/1000/sheba/reviews/rev_01J....result.json"
   }
   ```
2. **Injection-Free Plugin Invocation Contract** (configured in `host.toml` `[review_plugin]`):
   Sheba **never** interpolates file paths or module names into Lua or Vimscript source strings (preventing quote/`|` injection even when runtime paths contain special characters). Instead, Sheba passes data exclusively through environment variables (`SHEBA_REVIEW_REQUEST`, plus validated `SHEBA_REVIEW_MODULE` matching `^[A-Za-z0-9_.-]+$` or validated `SHEBA_REVIEW_CMD` matching `^[A-Z][A-Za-z0-9_]*$`) and invokes a **constant, fixed `-c` bootstrap command placed before `--`** (so Neovim executes it rather than treating it as a filename):
   - **Standard Lua Module Hook** (default):
     ```text
     nvim -c 'lua require(vim.env.SHEBA_REVIEW_MODULE).open(vim.env.SHEBA_REVIEW_REQUEST)' --
     ```
   - **Ex Command Hook**:
     ```text
     nvim -c 'lua vim.cmd({ cmd = vim.env.SHEBA_REVIEW_CMD, args = { vim.env.SHEBA_REVIEW_REQUEST } })' --
     ```
   - **Custom `argv_template`** (optional): Array of literal `argv` tokens executed via `execve` (no `/bin/sh -c`), replacing `{request_path}` only as a data argument.
3. **Structured Feedback Return (`ReviewResult v1`) & `--wait --json` Contract**:
   When the user finishes reviewing, the plugin atomically (`temp + replace`) writes `ReviewResult v1` to `result_path`:
   ```json
   {
     "schema_version": 1,
     "session_id": "rev_01J...",
     "status": "submitted",
     "reason": null,
     "summary": "Fix exit-code guard before merge.",
     "comments": [
       {
         "path": "src/sheba/cli.py",
         "start_line": 42,
         "end_line": 45,
         "side": "new",
         "body": "Return exit 4 on ungranted private resource.",
         "action": "request_change"
       }
     ]
   }
   ```
   - **Result Verification**: Before accepting `result_path`, Sheba safe-opens it (`dir_fd` + `O_NOFOLLOW`, `st_nlink == 1`, inside the `0700` review dir) and validates `schema_version == 1`, exact `session_id` match, valid `status` (`"submitted"` | `"cancelled"`), and worktree-contained comment paths. Corrupt, mismatched, or symlinked result files fail closed (`exit 6`).
   - **No-Result Pane Exit**: Only when the host-local Neovim/mux pane process exits cleanly without creating `result_path` (never merely because a remote client disconnects), `sheba review --wait --json` exits `0` and emits a deterministic `ReviewResult v1` object with `"status": "cancelled"`, `"reason": "closed_without_result"`, `"summary": null`, and `"comments": []`.

---

## 6. Neovim Management Frontend (`sheba.nvim`, `v0.4`)

`clients/nvim/` delivers **`sheba.nvim`**, a thin, version-agnostic (**Neovim `0.10+`**) Lua frontend built with modular Neovim UI components over `sheba --json` and CLI subcommands:

- **Thin-Client Principle**: `sheba.nvim` never parses `host.toml` directly, never writes host config files itself, and never bypasses Sheba's visibility, grant, or drift rules. Every read uses `sheba ... --json`; every mutation dispatches explicit CLI commands with clear confirmation and diff previews.
- **Core Interactive Views**:
  - **Config & Layer Inspector**: Browse effective 3-layer config (`Global` / `Machine` / `Project`) with provenance badges and visibility/grant diagnostics.
  - **Model, Profile & Plugin Manager**: Switch project/profile default models and toggle plugins across `Pi`, `Codex`, `dsh`, and `agy`.
  - **Resource Manager (`skill` / `mcp` / `rule`)**: Inspect visibility (`public` / `granted-projects` / `project-opt-in`), toggle per project, and trigger explicit `sheba grant` / `sheba sync`.
  - **T3 Code Shim Dashboard**: Inspect exported launchers, check digest/freshness status, and run `sheba export-bin`.
  - **Diff Review Handoff**: Launch the configured Neovim AI diff review plugin directly in-process via `ReviewBridge v1`.
- **Diagnostics**: Provides `:checkhealth sheba` verifying `sheba` CLI version, mux status, and review plugin adapter availability.

---

## 7. Diagnostics, Threat Model, Safe Sync & Recovery

### 7.1 Observation Contract (`sheba check` / `sheba doctor`) & Semantic Exit Codes
Every `sheba check [--json]` (and its read-only alias `sheba doctor [--json]`, sharing the same zero-write read model without creating lock files) separates:
1. **`Declared`**: Resolved 3-layer selection + provenance + visibility denials (`null` in zero-config mode).
2. **`On-Disk` & Readiness**: Resolved native host configuration on disk, exported shim state, affected host instances, and a zero-secret readiness summary (host binary/version check, missing provider URL or `env_var` presence only — never printing values; native OAuth status stays `unverified`), plus **one concrete executable next action** whenever blocked or incomplete.
3. **`Runtime Observed`**: Actual entry-specific runtime selection (`passed` / `failed` / `unmet` / `unverified`), separate from **Host-Managed Policy** ceilings. Original orchestrator session readouts may be supplied via `--evidence -`; missing readouts stay `unverified` with bounded candidate causes rather than guessing from disk.

Use `check` or `doctor` with `--surface SURFACE` and/or `--instance ID` to preview the launch selection. The accepted surfaces are `terminal-tui`, `t3-rpc`, `headless-print`, `headless-json`, `codex-app-server`, `codex-exec`, and `agy-acp`. Each host accepts its applicable subset. `readiness.launch` reports enabled, excluded and blocked components, the instance scope, the public-only boundary, approval ownership, and (for Pi) `readiness.launch.pi.guardrails` (`requested`, `planned`, `version`, `materialization`, `qualification`, `detail`). Preview does not add runtime evidence, performs zero writes, and `runtime_observed` retains its independent evidence requirement.

**Semantic Exit Codes**:
- `0`: Success (read commands observing drift still exit `0` with `drifted: true` in `--json`; `sheba review --wait --json` when closed cleanly without a result file exits `0` with `status: "cancelled"`).
- `1`: Reserved for future `sheba check --ci` policy, drift, or missing required evidence failure.
- `2`: Invalid CLI args, schema/unknown key, cross-layer privilege violation, broken explicit config path, insecure `host.toml` mode, invalid/colliding shim name, or shim recursion/endpoint-lock rejection.
- `3`: Missing or unresolvable required host binding, profile, resource ID, or env reference.
- `4`: Visibility/grant denial (including copied `.git` mismatch), ownership/shim-digest conflict, `needs_claim`, drift/conflict, post-confirm input change, lock contention (`state.lock`), unresolved `pending` transaction, unsafe target syntax, multi-instance endpoint mismatch, or unverified/lost write window on a shared native host file.
- `5`: Missing or incompatible target host binary/version, or unavailable mux/editor backend.
- `6`: Filesystem/internal I/O failure or invalid/mismatched `ReviewResult v1` payload.

### 7.2 Threat Model, Safe Local I/O & Secret Boundaries
Sheba targets a **single user on a local workstation** controlling their config dir, state dir, and Git worktrees. Repository-supplied declarations (`sheba.toml`), repo paths, and native mixed configs are **untrusted input**. Out of scope for `v0.1–v0.4` (tracked under [ROADMAP Future Hardening](../ROADMAP.md#future--team-ci-pinned-skills-additional-backends--hardening)): malicious same-UID concurrent processes tampering mid-operation, mount-namespace spoofing, extended OS ACL proofs beyond POSIX owner/mode (`0600`/`0700`), network filesystems, host power-loss durability, and runtime API-key proxy isolation.

Every local read/write resolves relative to its authorized root via Python stdlib `dir_fd`, `O_NOFOLLOW`, and `lstat`/`fstat` — rejecting `..` escape, static symlinks, hardlinked targets (`st_nlink > 1`), and non-regular files. `host.toml` enforces `uid == euid` + `0600` inside `0700` `$XDG_CONFIG_HOME/sheba` (`exit 2` on violation).

| Data Category | Permitted Read | Write Permitted | Redaction / Boundary Rule |
| --- | --- | --- | --- |
| **Global & Project TOML** (`global/config.toml`, `sheba.toml`) | Safe-open + closed schema validation | Never mutated by `sync` | Show layer, label, key path, logical IDs. |
| **Machine-Local** (`host.toml`, `0600`) | Safe-open + `uid`/`0600` in `0700` dir | Explicit `grant` / config CLI only | Redacted parse coords (`local.line.X.column.Y`); never echo raw private URLs in public logs or store plaintext keys. |
| **Sheba-Owned Artifacts** (`$XDG_DATA_HOME/sheba/bin/*`, `v1/ledger.json`, `v1/shims.json`, `projected/<scope>/`, `reviews/*.request|result.json`) | Safe-open inside Sheba roots | Sheba-owned (`export-bin`, `sync`, `grant`, `review`) | Zero plaintext secrets; marker + SHA-256 manifest guard on shims; revocable grant-scoped dirs for private projections. |
| **Native Mixed Configs** (`.pi/settings.json`, `models.json`, `config.toml`, host MCP/rule files) | Safe-open; parse declared/known safe keys only | Conditional safe sync (`FIELDS` / owned sections; never private `granted-projects` items in shared/Git files) | Whitelist known safe keys; redact unknown values; block multi-instance same-provider different-endpoint writes (`exit 4`). |
| **Trust & Managed Policies** (`trust.json`, `[projects]`, `/etc/codex/...`) | Safe-open extracting target verdict/policy only | **Never** | Report verdict/source; note when cloud/MDM policies remain `unverified`. |
| **Credentials & Sessions** (`auth.json`, keychains, `sessions/`) | **Zero readable opens (`open() == 0`) by Sheba (bounded up to successful `execve` in `_launch`)** | **Never** | Report `effective_credential_source = unverified`; never scan session bodies. |

### 7.3 Safe Native-File Sync, 3-Way Drift Protection & 3-Rule Recovery
When `sheba sync` writes to a shared mutable native host file (as opposed to Sheba-owned shims or isolated scope dirs):
- **Two-Part Exclusive Write-Window Gate**:
  1. *Version Eligibility*: Pinned `host@version x target` must have empirical `L2` exclusive write-window proof plus a real state-changing `L2` write test (advisory `flock`, repeated reads, or user confirmation never suffice). Targets lacking proof stay read-only / launch-shim-only with redacted diffs and native guidance.
  2. *Per-Operation Acquisition & Re-Read*: Each mutating `sync` (and `recover`) must verify/acquire the host's exclusive write window for **that specific write**, then inside `state.lock` re-read inputs, grants, affected `models.json`, target identity `(st_dev, st_ino)` + whole-file digest, and `v1/ledger.json` immediately before staging/replacing — aborting with `exit 4` and zero host writes if anything changed or the window cannot be held.
- **3-Way `(B, C, D)` Ownership & Drift Rules** (Baseline `B` in `v1/ledger.json`, Disk `C`, Desired `D`; sentinels `UNOWNED`, `MISSING`, `UNDECLARED`):
  - Existing unowned fields require explicit `sheba claim` before first write (`needs_claim`, `exit 4`) — never silently overwriting hand-edits.
  - `C == B == D` (`noop`) writes **zero** target or ledger bytes.
  - External drift (`C != B`) preserves disk and blocks conflicting sibling writes in the same atomic field group (`exit 4`); `C == D != B` (`converged_unrecorded`) requires explicit `claim --accept-current`; removed declarations (`orphaned`) preserve disk until explicit `release`.
- **Native Credential-Reference Projection Guard**: Before generating diffs, recording baselines, or writing any adapter-declared native auth leaf (e.g., provider `apiKey` or MCP `env`/`Authorization` fields), verify the field contains strictly an approved environment-variable reference (`$VAR` / `${VAR}`) rather than a raw plaintext key — failing closed (`exit 4`) if unexpected plaintext credentials appear in a target file.
- **Byte-Preserving Span Edits**: Keep untouched formatting and unknown keys intact; unsupported syntax (JSONC, duplicate keys, type mismatch) fails closed (`exit 4`).
- **Ledger-Only Operations (`claim`, `claim --accept-current`, `release`)**:
  - Hold `state.lock`, require **zero unresolved `pending` intent** for the target (if `pending` exists, exit `4` and require `sheba recover` first), mutate **only** `v1/ledger.json` atomically (`temp + fsync + os.replace`), and never edit or delete host files.
- **Single-Lock Atomic Commit & 3-Rule `sheba recover`**:
  - One `0700` `$XDG_STATE_HOME/sheba` holds `state.lock` and `v1/ledger.json` binding worktree root, `git-dir`, relative target path, and last-observed `(st_dev, st_ino)` (without `pending`, external inode replacement or lost ledger invalidates the prior claim -> `needs_claim`, zero overwrite).
  - Writes stage a same-dir `0600` temp file (`.sheba-tmp-<hash>-<txid>`), `fsync`, persist minimal `pending` intent (parent `(st_dev, st_ino)`, target pre-identity, `pre_digest`, `expected_digest`, `staged_identity`, `temp_name`, `next_fields`), `os.replace` onto target, then atomically advance `B`, update `(st_dev, st_ino)` to `staged_identity`, and clear `pending` (zero `.bak.*` litter).
  - `sheba recover` (inside `state.lock` and an active verified write window): (1) parent + pre-state match -> clean staged temp matching `staged_identity`, keep old `B`, clear `pending`; (2) parent + `staged_identity` + `expected_digest` match -> advance `B`, update identity, clear `pending`; (3) any other state -> preserve disk, old `B`, and `pending`, exit `4` until manually restored to a verifiable state.

---

## 8. Evidence Model, Core Test Suites & Target Code Layout

### Status Vocabularies & Evidence Ladder (`L0`–`L3`)
Two status vocabularies stay **strictly separate**:
- **Test Execution Status** (per run): `PASS`, `FAIL`, `BLOCKED` (missing prerequisite such as OS tracer, rex, tmux, nvim, or host binary), `NOT RUN`.
- **Capability Evidence State** (per `Host@Version x Instance x Entry x Scope x Capability`): `passed`, `failed`, `unmet` (host empirically lacks native support), `unverified` (missing, invalidated, `BLOCKED`, or `NOT RUN`).

Evidence tiers: **`L0`** (offline deterministic unit/contract tests), **`L1`** (offline hermetic fault-injection, dual-layer zero-secret-open audit hook + OS tracer + positive control bounded up to `execve` for `_launch`, crash recovery, shim `execve` tests), **`L2`** (isolated real-host / real-rex / real-tmux / real-nvim tests at pinned versions, zero real credentials), and **`L3`** (real terminal + T3 Code dual-entry evidence). Lower tiers never vouch for higher tiers; terminal runs never vouch for T3 Code threads.

### Core `pytest` Suites

| `pytest` Suite | Tier | Core Observable Assertions | Milestone Gate |
| --- | --- | --- | --- |
| `tests/test_config_visibility.py` | `L0` | 3-layer preference merge (`global` -> `machine` -> `project` -> `per-clone` -> `profile` -> `cli`), Phase 2 Final-State Authorization Gate, registered linked-worktree grant sharing vs. copied-main-`.git` AND copied-linked-worktree denial (`exit 4`, reverse `gitdir` pointer check), privilege-escalation rejection (`exit 2`), zero-config read-only fallback. | `v0.1`–`v0.4` |
| `tests/test_shims.py` | `L0`/`L1` | Default (`sheba-pi`, `sheba-codex`, `sheba-agy`), opt-in `sheba-dsh`, and profile shims, pre-write name collision check (`exit 2`), SHA-256 digest guard on refresh/`--prune` (`exit 4`), `--version`/`--help` minimal-env passthrough from ungranted dir, effective `--cwd`/`-C` grant enforcement, Pi `--mode rpc` + extension args + synthetic `T3_MCP_URL`/`T3_MCP_BEARER_TOKEN` env preservation + zero extra stdout, scrubbing of unauthorized `host.toml` `granted-projects` `env_var`s + public-only resource discovery on `sheba-codex app-server`, Codex `app-server` `exit 4` refusal for ungated `granted-projects` profiles (no `--profile`), recursion guard, zero secrets in shims. | `v0.1`, `v0.2` |
| `tests/test_sync_recover.py` | `L0`/`L1` | 3-way `(B, C, D)` matrix, credential-reference projection guard, byte-preserving edits, multi-instance endpoint mismatch block, active write-window check + in-lock re-read abort (`exit 4`), `claim`/`release` ledger-only + blocked by `pending`, inode-change invalidation, 4-boundary crash + 3-rule `recover`, zero `.bak.*` litter. | `v0.1` (write-capable targets), `v0.2` |
| `tests/test_secret_boundary.py` | `L1` | Isolated `HOME`/`XDG`, synthetic canaries, Python audit hook + OS tracer (+ positive control): zero readable opens on credentials/sessions across `check`/`doctor`/`init`/`import`/`sync`/`export-bin`/`_launch` (bounded up to successful `execve`), `0644 host.toml` rejection (`exit 2`), symlink/hardlink/escape rejection, zero lock-file creation during read-only `check`/`doctor`. | `v0.1`–`v0.4` |
| `tests/test_resources.py` | `L0`/`L1` | Unified `skill`/`mcp`/`rule` registry, flat profile presets, honest byte-footprint reporting (`unknown` for dynamic MCP schemas), `LICENSE`-preserving safe skill collection (no hardlinks/symlinks/escapes), revocable grant-scoped projection (zero private content in Git-tracked or shared configs), full `grant A -> enable -> revoke -> launch A/B` lifecycle, bundled workflow skills validation, `import --dry-run`, `model set --scope project`, static `completion`. | `v0.2` |
| `tests/test_mux_review.py` | `L0`/`L2` | `MuxAdapter` contract (isolated foreground `rex` local Unix-socket server & real `tmux` server integration + `zellij` slot & backend-neutral mock compliance, explicit backend selection with zero silent fallback, literal `argv` / quoted-`|` safety, distinct child-exit vs. spawn-failure vs. disconnect reporting), `ReviewBridge v1` host-local injection-free `nvim -c 'lua ...' --` + `vim.env` handoff verifying the plugin entrypoint is actually invoked (incl. runtime path with quotes & `|`), `submitted` round-trip, clean-exit `closed_without_result` handling (unaffected by remote client disconnect), invalid/mismatched `ReviewResult` rejection (`exit 6`). | `v0.3` |
| `tests/test_host_evidence.py` | `L2` | Pinned isolated host suites (`Pi`, `Codex` in `v0.1` split into required launch/plugin-toggle checks + per-target write-window checks + authorized clone A and unauthorized clone B sequentially entering the **same started `codex app-server` instance**; `dsh`, `agy` in `v0.2` recording `projected`/`enumerated`/`selected` per `host x resource`). | `v0.1`, `v0.2` |
| `tests/test_nvim_client.py` | `L1`/`L2` | Headless Neovim `0.10+` tests for `sheba.nvim` JSON parsing, view rendering, command dispatch, `:checkhealth sheba`, and in-process `ReviewBridge` handoff. | `v0.4` |

### Target Code Layout (Added Starting with `v0.1` Implementation PR)

```text
sheba/
├── pyproject.toml & uv.lock     # Python 3.12+ standalone wheel + locked dev deps
├── src/sheba/
│   ├── types.py                 # Core models, visibility/evidence enums, exit codes
│   ├── safeio.py                # dir_fd, O_NOFOLLOW/lstat/fstat guards, atomic replace
│   ├── config.py                # 3-layer loader (global / host.toml / project) & provenance
│   ├── policy.py                # Visibility rules, copy-safe grants, final-state auth gate
│   ├── state.py                 # state.lock, v1/ledger.json, 3-way drift & 3-rule recover
│   ├── jsonedit.py              # Byte-preserving JSON span editor & syntax guards
│   ├── shims.py                 # export-bin manifest/digest & _launch T3 Code shim engine
│   ├── cli.py                   # CLI entrypoints (check, sync, export-bin, grant, ...)
│   ├── hosts/                   # HostAdapter implementations (base, pi, codex; v0.2 dsh, agy)
│   ├── resources/               # v0.2 unified skill / mcp / rule registry & revocable projection
│   ├── mux/                     # v0.3 MuxAdapter (base, rex, tmux; zellij slot)
│   └── review/                  # v0.3 ReviewBridge v1 protocol for Neovim AI diff review
├── skills/                      # v0.2 bundled workflow skills (multi-model-collab, etc.)
├── clients/nvim/                # v0.4 sheba.nvim Lua management frontend (Neovim 0.10+)
└── tests/                       # Offline L0/L1/L2 pytest suites & synthetic fixtures
```
