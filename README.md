<img src="assets/banner.png" width="100%" alt="Sheba at night — three beams of light converge on Munchlax's teleport pad">

<h1 align="center"><img src="assets/icon.svg" width="72" height="72" align="middle" alt="Munchlax holding a terminal and raising a red gear">&nbsp;Sheba</h1>

<p align="center">
  <strong>Unified configuration, resource, and workbench control plane for local Coding Agents (Pi, Codex, dsh, agy).</strong>
</p>

<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#install-from-a-wheel">Install Sheba</a> · <a href="#day-0-setup">Setup and recovery</a><br>
  Run <code>sheba check --json</code> for a read-only readiness report. No sign-in required.
</p>

<p align="center">
  <a href="docs/DESIGN.md">Design</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="LICENSE">MIT License</a>
</p>

---

> **Status.** The `v0.1` Launch Release Gate passed. The current pins are Pi `1.10.0`, Codex `0.179.0`, and AGY `1.6.2`. The `v0.2` commands and four host adapters are implemented. The `v0.2` Release Gate is **BLOCKED** pending managed Pi MCP, authenticated AGY runtime selection, and pinned standalone DSH evidence.
>
> `v0.3` is implemented and verified on Linux for `MuxAdapter` with `rex` CLI and server `1.0.1` (`api_revision: 31`) and `tmux` `3.5a`, `ReviewBridge v1` with host-local Neovim `0.11.2`, the updated `ai-diff-review` skill, and static `completion`. The reserved `zellij` slot exits `5`. Live `zellij` and `herdr-core` evaluation, Darwin `posix_spawn` / `LOCAL_PEERCRED`, and Linux unprivileged forked-child `os_strace` remain **BLOCKED** / `unverified`.

## What Sheba Solves

Developers running multiple local Coding Agents (**Pi**, **Codex CLI**, **dsh**, **agy**) across repositories, Git worktrees, direct terminals, and orchestrators like **T3 Code** end up juggling fragmented config files, default models, plugins, skills, MCP servers, rules, and editor/terminal handoffs.

Sheba provides one clean, offline-first control plane without patching upstream agent binaries or leaking secrets into Git:

- **3-Tier Config & Visibility (`v0.1`)**: Compose **Git-synced Global defaults**, **`0600` Machine-Local bindings (`host.toml`)**, and **Project declarations (`sheba.toml`)** with fail-closed visibility (`public`, `granted-projects`, `project-opt-in`) and copy-safe clone/worktree grants.
- **Multi-Host Config, Default Models & Plugins (`v0.1`–`v0.2`)**: Manage **Pi** & **Codex** first (`v0.1`), then **dsh** & **agy** (`v0.2`), preferring launch-time projection and unlocking shared native-file writes only per verified `host@version x target` with 3-way drift protection.
- **T3 Code Exported Launchers (`v0.1`–`v0.2`)**: Export lightweight executable shims (`sheba export-bin`) for both default hosts (`sheba-pi`, `sheba-codex`, and `sheba-agy`) and named profile entries (`pi-corp`, `codex-fast`) so T3 Code launches unmodified native hosts via clean `execve`. The reserved `sheba-dsh` launcher requires `--include-unverified` while DSH remains unverified.
- **Unified `skill` / `mcp` / `rule` & Bundled Workflow Skills (`v0.2`)**: Maintain one canonical registry with revocable grant-scoped private projection, flat presets, honest byte-footprint reporting, and reusable workflow skills (`multi-model-collab`, `adversarial-review`, `ai-diff-review`).
- **Pluggable Multiplexer Bridge & AI Diff Review Contract (`v0.3`)**: Open panes/windows on demand (`rex` & `tmux` first-class behind `MuxAdapter`, explicit backend selection with no silent fallback, plus a reserved `zellij` slot), view files/diffs in host-local Neovim, run visible commands, and integrate with a dedicated Neovim AI diff review plugin via injection-free `ReviewBridge v1`.
- **Neovim Management Frontend (`v0.4`)**: Interactive `sheba.nvim` (`0.10+`) UI built over `sheba --json` — zero duplicated config logic, no standalone fullscreen TUI.
- **Zero-Secret-Open & Honest Evidence**. Sheba keeps plaintext keys out of Git and shims and keeps credentials, transcripts, and user-owned session directories closed. It enumerates a disposable session directory only when retiring its projection. Execution statuses and capability states are reported separately.

## Configuration Layers at a Glance

| Layer | Scope | Git-Synced | Role |
| --- | --- | --- | --- |
| **Global** | `$XDG_CONFIG_HOME/sheba/global/` | Yes | Shared defaults, portable model templates, named profiles, public plugins, canonical `skill`/`mcp`/`rule` definitions (zero secrets). |
| **Machine-Local** | `$XDG_CONFIG_HOME/sheba/host.toml` (`0600`) | Never | Host binary paths, private endpoints, credential `env_var` names, visibility overrides, copy-safe clone `grants`, private per-clone overrides, mux/review-plugin settings. |
| **Project** | `<worktree>/sheba.toml` | Yes | Repo default model/profile IDs, enabled/disabled plugins/skills/MCPs/rules, repo-local relative assets (untrusted input; cannot escalate visibility). |

## Day-0 Setup

Make Pi `1.10.0` available on `PATH` or configure its binary in `host.toml`. For Codex `0.179.0` or AGY `1.6.2`, substitute `codex` or `agy` for `pi`. Run these commands from the intended worktree and record the initial check for comparison.

```sh
sheba check --host pi --json
sheba bootstrap pi --profile daily --dry-run --json
```

The preview writes nothing. Review `changes`, `instance`, `entries` and `blockers`. Bootstrap adds the standard `clean` and `daily` profiles and publishes launchers across hosts. It leaves the worktree's `sheba.toml` alone.

**Before confirming**, pause other writers. Back up these files together in private storage, preserving permissions, and note any missing paths. Adjust these defaults for your XDG settings and configured overrides.

- `~/.config/sheba/global/config.toml` and `~/.config/sheba/host.toml` (Machine, `0600`).
- Affected launchers in `~/.local/share/sheba/bin/` and their manifest `~/.local/state/sheba/v1/shims.json`.

**Instance data.** By default, Sheba uses the profile's bound instance or an existing native directory, in that order. If neither exists, it looks for a managed instance named `default`. Record which roots already exist before applying.

- `--instance native` reuses the host directory without editing it. `--instance managed --instance-name ID` selects a managed instance by name. Neither option can override a conflicting profile binding.
- For any managed name, including `default`, bootstrap can reuse a registered public instance at its configured root. It rejects private instances. Sheba creates a new instance at `~/.local/share/sheba/instances/<host>/<ID>/` only if the name is unregistered and the path is safe and does not yet exist. New instances have minimal settings and are visible to all projects.
- Even in native mode, bootstrap can create a separate public root for Codex app-server or AGY ACP (`codex-public` or `agy-public` under `instances/`).

**Apply and check.** Review the final interactive plan before accepting it. Expect `applied` or `unchanged`. Check the selected profile, `shim.status` and `blockers`. A current launcher does not prove runtime selection.

```sh
sheba bootstrap pi --profile daily
sheba check --host pi --json
```

For automation, replace `--dry-run` with `--accept-plan DIGEST` using the preview's `plan_digest` and keep the other options. Alternatively, use `--yes` to approve the current plan. Without `--profile`, a fresh setup defaults to `daily` and an existing selection is preserved. `--model` opts into a specific model. `--guardrails` records intent for Pi daily and reports it as unverified.

**Sign-in.** The default launchers are `sheba-pi`, `sheba-codex`, and `sheba-agy`. If needed, sign in to Pi through the chosen interactive launcher. Use Codex's native login with `CODEX_HOME` set to the intended root. The public app-server root may need a separate login. Managed AGY standalone remains unverified and its launch guard returns exit 4. Export DSH explicitly with `sheba export-bin --include-unverified`.

**Manual recovery.** Bootstrap has no undo command.

1. Stop affected hosts and writers. Compare with the backups and reconcile any later edits first.
2. Restore the configs, launchers and manifest together with their original permissions. Move aside only those files that this run added. Leave native data and the state lock (`~/.local/state/sheba/state.lock`) intact.
3. Leave all pre-existing roots in place. Only move a managed or public root if you can confirm this run created it and nothing still uses it. Move it intact to private storage to preserve logins and sessions.
4. Rerun `sheba check --host pi --json` and compare the profile, launcher status and blockers with the initial check.

To inspect native bindings, run `sheba import --dry-run --host pi --json`. Use `sheba import --apply --host pi` to preview and confirm the verified subset. Unknown gateways are written to Machine configuration with grant-scoped visibility. Import leaves default selections and project grants under your control.

## Launch and Inspect

Use `sheba run` directly, or use the same `$XDG_DATA_HOME/sheba/bin` launcher for a terminal and T3 Code. An unset `XDG_DATA_HOME` defaults to `$HOME/.local/share`. The `clean` profile retains applicable native discovery and user configuration.

```sh
sheba run pi --profile daily -- --mode rpc --no-session
sheba run codex --profile daily -- app-server
sheba run agy --profile daily -- acp --stdio
sheba doctor --host pi --profile daily --instance work --surface t3-rpc --json
```

`--instance` selects an existing ID under the usual precedence and grant rules. Trusted v1 plugins and resources can use `surfaces` to limit where they run. `check` and `doctor` preview filtering and approval ownership. Pi RPC approval belongs to the RPC client and remains unverified by Sheba. Codex app-server and AGY ACP use dedicated public mappings. Pi Lite r1 retains its separate terminal launcher and qualification. See the [shared launcher design](docs/DESIGN.md#32-t3-code-exported-launchers-sheba-export-bin--invocation-topologies).

## Day-1 Workflow (`v0.1`)

```sh
# 1. Zero-config read-only check / readiness summary (zero writes, zero lock files)
sheba check --json   # alias: sheba doctor --json

# 2. Scaffold minimal public <worktree>/sheba.toml (preserves existing files)
sheba init

# 3. Preview and export T3-Code-callable shims, printing copy-ready absolute paths
sheba export-bin --dry-run
sheba export-bin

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

## v0.2 Resources and Commands

Define resources in the `skills`, `mcps`, and `rules` catalogs. Profiles use flat lists of resource IDs, and worktrees can enable or disable resources in `sheba.toml`. Private resources require a clone grant. `sheba check --json` reports visible byte footprints and records dynamic MCP schema size as `unknown`. The bundled `multi-model-collab`, `adversarial-review`, and `ai-diff-review` skills are disabled by default.

```sh
sheba import --dry-run --json
sheba model set team-fast --scope project --host codex --json
sheba completion zsh  # Also supports bash and fish
sheba sync --host pi --target project_settings --profile pi-corp --json
sheba sync --prune-retired-tombstones --json
```

In v0.3 the installed `sheba completion` command prints pre-generated UTF-8 scripts for Bash, Fish, and Zsh. If you rely on Python startup or exit hooks, use `SHEBA_COMPLETION_PYTHON=1 sheba completion zsh` to run the installation’s Python interpreter. A nonempty `PYTHONIOENCODING` also selects Python.

`import --dry-run` proposes sanitized TOML. `model set --scope project` saves a declared model and reports the effective model for the next launch. `sync --target` selects a native target, and `--profile` selects the profile for superseded projection cleanup. Restart old host processes before `sync --prune-retired-tombstones`, which compacts retirement records across hosts and profiles.

### Install from a wheel

Use Python 3.12+ and `uv` in a directory with no existing `.venv` and one trusted Sheba wheel in `dist/`. From a fresh checkout, `uv build --wheel` can prepare it. `--link-mode copy` keeps the bundled skills single-linked. [Offline installation and validation](specs/002-v02-resources-hosts/quickstart.md#2-offline-l0--l1-core-suites--wheel-packaging-check).

```sh
uv venv
uv pip install --offline --no-build --link-mode copy dist/sheba-*.whl
. .venv/bin/activate
sheba check --json
```

Inspect `readiness` and `blockers`. A missing host can appear as `missing_host_binary`. Run `deactivate` to leave the environment. Keep it while any exported launcher points to it.

### Host Capability Status

| Host | Pinned version | Resource evidence |
| --- | --- | --- |
| Pi | `1.10.0` | Skills and rules are `PASS` / `passed` in standalone and RPC. Managed stdio and streamable HTTP MCP projection remains `unverified`. An enabled Pi MCP request exits `4`. |
| Codex | `0.179.0` | All eight resource probes are `PASS` / `passed` across standalone and `app-server`, including both MCP transports. |
| AGY | `1.6.2` | Unauthenticated terminal login, MCP and plugin inventory, and ACP protocol 1 probes are `PASS`. Authenticated model, profile, plugin, and resource selection remains `BLOCKED` / `unverified`. |
| `dsh` | — | `BLOCKED` / `unverified`. Deferred to later native TUI and Web integration. |

Ordinary Pi sessions require Pi `1.10.0`. The shim admits the pinned Linux x86_64 standalone distribution and the recognized npm launcher layout at that version.

Shared native writes are admitted per host version and target. Pi `1.10.0` `.pi/settings.json` is admitted. Native lock contention and stale-lock reclaim, followed by claim, sync, and RPC reload, passed on the pinned Linux x86_64 standalone distribution. Pi `.pi/models.json`, Codex `0.179.0` `config.toml`, AGY `1.6.2` `user_mcp_config` and `user_plugins`, and `dsh` are unadmitted. [Historical Phase 8 gate evidence](specs/002-v02-resources-hosts/tasks.md#final-gate-evidence-summary).

## v0.3 Multiplexer Bridge and AI Diff Review

```sh
sheba mux status --json
sheba mux open src/sheba/cli.py:42 --json
sheba mux run --wait --json -- pytest -q
sheba review main..HEAD --annotations notes/findings.json --wait --json
```

Set `[mux]` and `[review_plugin]` only in machine-local `0600` `host.toml` (`exit 2` in `sheba.toml` or `global/config.toml`) and select the backend explicitly (`exit 5` if unavailable, zero silent fallback).
`ReviewBridge v1` hands off to host-local Neovim without injection via `lua_module`, `ex_command`, or a trusted `argv_template` wrapper that takes `{request_path}` as data, exchanging atomic `0600` `ReviewRequest v1` and `ReviewResult v1` files in `0700` runtime directories (`--wait` returns `closed_without_result` with `exit 0` on a clean close without a result, or `exit 6` on editor failure or an invalid result).
The dual-layer zero-secret-open audit uses Python audit hooks and OS tracing across the CLI and mux-launched `_exec` helpers.

| Linux capability check | Execution status | Capability state |
| --- | --- | --- |
| Isolated `rex` and `tmux` pane lifecycles | `PASS` | `passed` |
| Neovim review round-trips and clean cancellation | `PASS` | `passed` |
| Reserved `zellij` slot rejects selection at `L0`/`L1` | `PASS` | `passed` |
| Live `zellij` and `herdr-core` probes | `BLOCKED` | `unverified` |

The isolated Linux lifecycle tests verified pane creation, wait, and cleanup on both backends. Both backends met their warm pane median goals in all three final Phase 25 runs on an ordinary wheel installation. Rex took `159.60–169.70 ms` (goal `< 250 ms`) and tmux took `59.93–94.47 ms` (goal `< 100 ms`). The tmux p95 ranged from `127.04 to 172.16 ms`.

Both backends also met their goals in all three runs on a separately precompiled installation of the same wheel. [Benchmark results and earlier misses](specs/003-v03-mux-review/mux-evaluation.md#phase-25-paired-wheel-runs) · [v0.3 Quickstart](specs/003-v03-mux-review/quickstart.md).

## Daily presets after v0.3

The [daily presets CLI](docs/daily-presets.md) can explain what is missing on this machine. These commands are read-only. Check `blockers` and `can_apply` even when a preview exits successfully.

```sh
sheba preset apply pi-lite --dry-run --json
sheba check --preset pi-lite --json
sheba doctor --preset dsh-lite --json
```

**Pi Lite revision 1 is qualified for manual interactive terminals on the pinned Linux x86_64 Pi 1.10.0 standalone with Guardrails 0.24.2.** Evidence comes from two isolated homes on one physical machine using the installed wheel and native L2 PTY trials. A second physical machine is optional and remains unverified. Pi r1 smart, both r2 modes and both DSH modes remain blocked.

Use the [offline Pi preparation guide](specs/004-v03-daily-presets/quickstart.md#offline-pi-rehearsal) to restore a verified component tree to `SOURCE`. Configure the dedicated instance and set `hosts.pi.preset_binary` to the pinned executable if it differs from your native Pi binding. Confirm the instance permits optional assistance, then confirm installation separately. The dedicated instance may need a separate login.

```sh
sheba preset apply pi-lite --revision 1 --instance personal --source "$SOURCE"
"${XDG_DATA_HOME:-$HOME/.local/share}/sheba/preset-bin/pi-lite"
sheba preset remove pi-lite
```

Once `sheba/preset-bin` precedes any other `pi-lite` on `PATH` (check `path_precedence` in `sheba check --preset pi-lite --json`), you can invoke `pi-lite` directly. Ordinary edits proceed without per-write approval. An identical command may reuse a session allowance. Reload can remove protection, and native edit previews can read sensitive files. Jiti filesystem caching stays disabled with `JITI_FS_CACHE=0`. Use `sheba preset recover pi-lite --dry-run` to inspect an interrupted operation. Removal preserves native Pi and host data.

Smart approval will require separate consent in each worktree. Stale consent blocks launch. Select `--approval manual` on the affected worktree to withdraw it. Stop older processes separately. For Codex, start a new task after withdrawing a skill to exclude its previous content from the next request.

## Delivery Plan

| Release | Focus |
| --- | --- |
| **[`v0.1`](ROADMAP.md#v01--3-layer-config-core-pi--codex-launch--t3-code-shims)** | 3-layer config + copy-safe grants, `check`/`doctor`/`init`, Pi & Codex launch shims (`sheba export-bin`), and capability-gated native sync. |
| **[`v0.2`](ROADMAP.md#v02--unified-skill--mcp--rule-dsh--agy--bundled-workflow-skills)** | Unified `skill`/`mcp`/`rule` + revocable private projection, `dsh` & `agy` adapters + shims, `import --dry-run`, `model set`, static `completion`, and bundled workflow skills. |
| **[`v0.3`](ROADMAP.md#v03--pluggable-multiplexer-bridge--neovim-ai-diff-review-interface)** | Multiplexer evaluation benchmark, pluggable `MuxAdapter` (`rex` & `tmux` first-class; `zellij` slot), and `ReviewBridge v1` for custom Neovim AI diff review plugins. |
| **[`v0.4`](ROADMAP.md#v04--shebanvim-interactive-management-frontend)** | `sheba.nvim` (`0.10+`) interactive management UI over `sheba --json`. |
| **[`Future`](ROADMAP.md#future--team-ci-pinned-skills-additional-backends--hardening)** | Possible future candidates (not yet committed): `sheba check --ci`, pinned `sheba skill add <repo>@<sha>`, `zellij` / `herdr-core`, worktree-mux binding, named proxies, `prompt`/`hook`/`subagent`, experimental OSC 7501, external secret-manager integration (for example, `op run`-style injection), and OS hardening. |

See [docs/DESIGN.md](docs/DESIGN.md) for the authoritative architecture and contracts, and [ROADMAP.md](ROADMAP.md) for milestone exit gates.

## Local Contributor Setup

Enable the repository's POSIX Git guardrails before committing:

```sh
git config --local core.hooksPath .githooks
```

## License

Sheba's code is released under the [MIT License](LICENSE).

Sheba uses the [standard icon](https://github.com/poryatlas/poryatlas/blob/faef3e520bc75c57fa13937e981eac817a015389/assets/sheba.svg) (512 × 512 SVG) and [nighttime banner](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/assets/banners/sheba.png) (2172 × 724 PNG) from Pory Atlas unchanged. The terminal prompt and gear remain distinct at 72 px in both themes. Both designs feature Munchlax in [unofficial Pokémon fan art](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/docs/ARTWORK.md#sheba). The code license does not cover the character.
