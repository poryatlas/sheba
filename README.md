<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Sheba Logo">
</p>

<h1 align="center">Sheba</h1>

<p align="center">
  <strong>Unified configuration, resource, and workbench control plane for local Coding Agents (Pi, Codex, dsh, agy).</strong>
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

> **Status**: `v0.1` core launch implementation has passed the Launch Release Gate (pinned **Pi `0.85.1`** and **Codex `0.172.0`** launch/plugin projection, `sheba export-bin` launchers, and dual-layer zero-secret-open auditing). Capability-gated native-file sync (`claim`/`release`/`sync`/`recover`) is currently admitted **only** for pinned **`pi@0.85.1` `.pi/settings.json`**; unverified host versions and all other native targets (including Codex `config.toml` and Pi `models.json`) remain read-only/preview-only, and `dsh`/`agy` remain planned for `v0.2`.

## What Sheba Solves

Developers running multiple local Coding Agents (**Pi**, **Codex CLI**, **dsh**, **agy**) across repositories, Git worktrees, direct terminals, and orchestrators like **T3 Code** end up juggling fragmented config files, default models, plugins, skills, MCP servers, rules, and editor/terminal handoffs.

Sheba provides one clean, offline-first control plane without patching upstream agent binaries or leaking secrets into Git:

- **3-Tier Config & Visibility (`v0.1`)**: Compose **Git-synced Global defaults**, **`0600` Machine-Local bindings (`host.toml`)**, and **Project declarations (`sheba.toml`)** with fail-closed visibility (`public`, `granted-projects`, `project-opt-in`) and copy-safe clone/worktree grants.
- **Multi-Host Config, Default Models & Plugins (`v0.1`–`v0.2`)**: Manage **Pi** & **Codex** first (`v0.1`), then **dsh** & **agy** (`v0.2`), preferring launch-time projection and unlocking shared native-file writes only per verified `host@version x target` with 3-way drift protection.
- **T3 Code Exported Launchers (`v0.1`–`v0.2`)**: Export lightweight executable shims (`sheba export-bin`) for both default hosts (`sheba-pi`, `sheba-codex` in `v0.1`; `sheba-dsh`, `sheba-agy` in `v0.2`) and named profile entries (`pi-corp`, `codex-fast`) so T3 Code launches unmodified native hosts via clean `execve`.
- **Unified `skill` / `mcp` / `rule` & Bundled Workflow Skills (`v0.2`)**: Maintain one canonical registry with revocable grant-scoped private projection, flat presets, honest byte-footprint reporting, and reusable workflow skills (`multi-model-collab`, `adversarial-review`, `ai-diff-review`).
- **Pluggable Multiplexer Bridge & AI Diff Review Contract (`v0.3`)**: Open panes/windows on demand (`rex` & `tmux` first-class behind `MuxAdapter`, explicit backend selection with no silent fallback, plus interfaces for `zellij`/`wezterm`), view files/diffs in host-local Neovim, run visible commands, and integrate with a dedicated Neovim AI diff review plugin via injection-free `ReviewBridge v1`.
- **Neovim Management Frontend (`v0.4`)**: Interactive `sheba.nvim` (`0.10+`) UI built over `sheba --json` — zero duplicated config logic, no standalone fullscreen TUI.
- **Zero-Secret-Open & Honest Evidence**: Never stores plaintext keys in Git or shims, never opens credential/session files (`auth.json`, keychains, `sessions/`), and keeps execution statuses strictly separate from verified capabilities.

## Configuration Layers at a Glance

| Layer | Scope | Git-Synced | Role |
| --- | --- | --- | --- |
| **Global** | `$XDG_CONFIG_HOME/sheba/global/` | Yes | Shared defaults, portable model templates, named profiles, public plugins, canonical `skill`/`mcp`/`rule` definitions (zero secrets). |
| **Machine-Local** | `$XDG_CONFIG_HOME/sheba/host.toml` (`0600`) | Never | Host binary paths, private endpoints, credential `env_var` names, visibility overrides, copy-safe clone `grants`, private per-clone overrides, mux/review-plugin settings. |
| **Project** | `<worktree>/sheba.toml` | Yes | Repo default model/profile IDs, enabled/disabled plugins/skills/MCPs/rules, repo-local relative assets (untrusted input; cannot escalate visibility). |

## Day-1 Workflow (`v0.1`)

```sh
# 1. Zero-config read-only check / readiness summary (zero writes, zero lock files)
sheba check --json   # alias: sheba doctor --json

# 2. Scaffold minimal public <worktree>/sheba.toml (preserves existing files)
sheba init

# 3. Preview and export T3-Code-callable shims, printing copy-ready absolute paths
sheba export-bin --dry-run
sheba export-bin
# -> /home/<user>/.local/share/sheba/bin/sheba-pi
# -> /home/<user>/.local/share/sheba/bin/sheba-codex

# 4. Paste the absolute shim path into T3 Code, then inspect entry evidence
sheba check --host pi --entry t3:sheba-pi --json
```

> **Note on Reused Codex `app-server` Processes**: When T3 Code reuses one `codex app-server` across multiple threads/repos, a plain `execve` shim cannot re-authorize subsequent RPC threads. In `v0.1`, `sheba-codex app-server` keeps all Sheba-managed bindings (stripping `host.toml` `granted-projects` `env_var`s) and discoverable Sheba resources strictly **`public`-only**, while `granted-projects` profile shims fail closed (`exit 4`) on `app-server` and work normally on single-session `codex` or per-thread Pi `--mode rpc` launches.

```json
{
  "schema_version": 1,
  "host": "pi",
  "profile": null,
  "entry": "t3:sheba-pi",
  "declared": {
    "provider": null,
    "model": null,
    "visibility": null,
    "provenance": {
      "host": {
        "value": "pi",
        "source_layer": "cli",
        "source_label": "cli"
      }
    }
  },
  "on_disk": { "provider": null, "model": null, "source": null },
  "shim": { "name": "sheba-pi", "status": "current" },
  "runtime_observed": {
    "status": "unverified",
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  },
  "next_action": "Supply redacted thread readout via `sheba check --host pi --entry t3:sheba-pi --evidence -` to verify runtime selection."
}
```

## Delivery Plan

| Release | Focus |
| --- | --- |
| **[`v0.1`](ROADMAP.md#v01--3-layer-config-core-pi--codex-launch--t3-code-shims)** | 3-layer config + copy-safe grants, `check`/`doctor`/`init`, Pi & Codex launch shims (`sheba export-bin`), and capability-gated native sync. |
| **[`v0.2`](ROADMAP.md#v02--unified-skill--mcp--rule-dsh--agy--bundled-workflow-skills)** | Unified `skill`/`mcp`/`rule` + revocable private projection, `dsh` & `agy` adapters + shims, `import --dry-run`, `model set`, static `completion`, and bundled workflow skills. |
| **[`v0.3`](ROADMAP.md#v03--pluggable-multiplexer-bridge--neovim-ai-diff-review-interface)** | Multiplexer evaluation benchmark, pluggable `MuxAdapter` (`rex` & `tmux` first-class; `zellij`/`wezterm` interfaces), and `ReviewBridge v1` for custom Neovim AI diff review plugins. |
| **[`v0.4`](ROADMAP.md#v04--shebanvim-interactive-management-frontend)** | `sheba.nvim` (`0.10+`) interactive management UI over `sheba --json`. |
| **[`Future`](ROADMAP.md#future--team-ci-pinned-skills-additional-backends--hardening)** | Possible future candidates (not yet committed): `sheba check --ci`, pinned `sheba skill add <repo>@<sha>`, `zellij`/`wezterm`, worktree-mux binding, named proxies, `prompt`/`hook`/`subagent`, experimental OSC 7501, explicit `sheba run`, and OS hardening. |

See [docs/DESIGN.md](docs/DESIGN.md) for the authoritative architecture and contracts, and [ROADMAP.md](ROADMAP.md) for milestone exit gates.

## Local Contributor Setup

Enable the repository's POSIX Git guardrails before committing:

```sh
git config --local core.hooksPath .githooks
```

## License

Released under the [MIT License](LICENSE).
