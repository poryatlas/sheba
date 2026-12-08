# Configuration & State Schema Contracts (`v0.2`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **v0.1 Baseline**: [`001-v01-core-launch/contracts/config-schema.md`](../../001-v01-core-launch/contracts/config-schema.md)

All `v0.1` TOML schemas, defaults, closed-key validations, and `schema_version = 1` semantics remain **100% backward compatible**. Every `v0.2` addition below is strictly closed: unknown keys, cross-layer privilege escalations, nested bundle algebra, or repo-local `(kind, id)` collisions fail closed with `exit 2`; unknown logical IDs fail closed with `exit 3`; unauthorized private or `project-opt-in` selections fail closed with `exit 4`.

---

## 1. Layer 1 — Global Config (`$XDG_CONFIG_HOME/sheba/global/config.toml`)

Git-tracked, zero plaintext secrets, zero machine-specific absolute paths. Top-level closed keys extend `v0.1` with `skills`, `mcps`, and `rules`:

- Allowed top-level keys: `schema_version`, `defaults`, `model_templates`, `providers`, `models`, `plugins`, `profiles`, **`skills`**, **`mcps`**, **`rules`**.

```toml
schema_version = 1

[defaults]
host = "pi"
model = "fast-v2"

# --- v0.2 Unified Resources (all catalog entries default to enabled_by_default = false) ---

[skills.code-hygiene]
path = "skills/code-hygiene"          # relative to Global catalog dir; must contain SKILL.md
visibility = "public"                 # defaults to "public" in global/config.toml
enabled_by_default = false            # defaults to false
hosts = ["pi", "codex", "dsh", "agy"]

[rules.concise-diffs]
path = "rules/concise-diffs.md"       # OR `text = "..."` (mutually exclusive -> exit 2)
visibility = "public"
enabled_by_default = false
hosts = ["pi", "codex", "agy"]

[mcps.docs-search]
transport = "stdio"                   # "stdio" | "streamable-http"
command = "bin/docs-mcp"              # Global stdio command MUST be trusted catalog-relative path
args = ["--readonly"]                 # literal string array only; zero shell expansion
visibility = "public"
enabled_by_default = false
hosts = ["codex", "agy"]

# --- v0.2 Host-Native Model Compat & Plugin Declarations (AGY / dsh) ---

[providers.public_default]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://api.public.example.invalid/v1"
visibility = "public"

[models.fast-v2]
remote_id = "fast-v2"
provider = "public_default"
visibility = "public"

[models.fast-v2.native.agy]
effort = "high"                       # optional: "low" | "medium" | "high" | "xhigh" | "max"
mode = "plan"                         # optional: "accept-edits" | "auto" | "plan"
agent = "reviewer"                    # optional: ID_RE

[plugins.agy-lint]
host = "agy"                          # AGY native_ref MUST match ID_RE (plugin directory ID under <gemini_dir>/config/plugins/)
native_ref = "agy-lint"               # dsh plugins stay CapabilityState.UNVERIFIED until pinned standalone dsh L2 passes
visibility = "public"
enabled_by_default = false

# --- v0.2 Flat Profile Presets (flat logical ID lists only; zero nested presets) ---

[profiles.codex-review]
host = "codex"
shim_name = "codex-review"
default_model = "fast-v2"
plugins_enable = []
plugins_disable = []
skills = ["adversarial-review", "code-hygiene"]
skills_disable = []
mcps = ["docs-search"]
mcps_disable = []
rules = ["concise-diffs"]
rules_disable = []
arg_precedence = "caller-wins"
```

**Global Validation Rules**:
- Global `[skills.<id>]`, `[rules.<id>]`, and `[mcps.<id>]` paths MUST be relative to the Global catalog directory (no absolute paths, no `..`, no `$VAR`/backticks -> `exit 2`).
- Global `[mcps.<id>]` MUST NOT declare raw `env_var`, `base_url`, raw headers, or `env = {...}` maps (`exit 2`). A Global `streamable-http` MCP MUST declare `endpoint_ref` referencing a `ProviderRoute` with non-null `base_url` and `auth_kind in {"api-key", "none"}` (`auth_kind == "oauth"` or missing `base_url` -> `exit 2`), and may additionally declare `env_ref` (an `McpEnvBinding.id`) ONLY when `ProviderRoute.auth_kind == "none"` (combining a credentialed `auth_kind == "api-key"` provider with an extra `env_ref` fails closed `exit 2`). All referenced bindings are conjunctively authorized in Phase 2.
- `[models.<id>.native.agy]` closed keys: `effort` (`low|medium|high|xhigh|max`), `mode` (`accept-edits|auto|plan`), `agent` (`ID_RE`). `[plugins.<id>]` for `host = "agy"` requires `native_ref` matching `ID_RE` and MUST NOT start with the reserved Sheba resource-plugin prefixes `"sheba-skill-"` or `"sheba-rule-"` (`exit 2`); `host = "dsh"` stays `CapabilityState.UNVERIFIED` until empirically pinned.
- Trusted Global/Machine layers MAY override ONLY `enabled_by_default` and `hosts` of a bundled skill ID; bundled `visibility` stays fixed `"public"` and bundled `path` stays immutable (`exit 2` on attempting to override `path` or `visibility`). Cross-layer enable/disable precedence (lowest -> highest): declaration `enabled_by_default` -> Project top-level -> Project `[hosts.<h>]` -> Machine `clone_overrides` -> active Profile.
- Profile preset keys (`skills`, `mcps`, `rules`, `skills_disable`, `mcps_disable`, `rules_disable`) on `ProfileConfig` MUST be flat arrays of `ID_RE` strings; opposing enable/disable lists within the same profile MUST be disjoint (`exit 2`); nested keys (`presets`, `extends`, `include`), nested arrays/tables, or preset-reference syntax fail closed (`exit 2`).

---

## 2. Layer 2 — Machine-Local Config (`$XDG_CONFIG_HOME/sheba/host.toml`, `0600`)

Never in Git. Directory `0700`, file `0600`, `uid == euid`, `st_nlink == 1`. Parse errors emit redacted coordinates `local.line.<N>.column.<M>` only.

- Allowed top-level keys extend `v0.1` with **`skills`**, **`mcps`**, **`rules`**.
- `[hosts]` allowed host keys expand from `{"pi", "codex"}` to `{"pi", "codex", "dsh", "agy"}`.
- All Machine-Local resource definitions (`[skills.*]`, `[mcps.*]`, `[rules.*]`) default to `visibility = "granted-projects"` and `enabled_by_default = false`.

```toml
schema_version = 1

[hosts.pi]
binary = "/home/user/.nvm/versions/node/v24.14.0/bin/pi"
agent_dir = "/home/user/.pi/agent"
offline = true

[hosts.codex]
binary = "/home/user/.local/bin/codex"
codex_home = "/home/user/.codex"

[hosts.codex.public]
codex_home = "/home/user/.local/share/sheba/codex-public"

[hosts.agy]
binary = "/home/user/.local/bin/agy"
root_dir = "/home/user/.gemini"

[hosts.agy.public]
# Dedicated public-only discovery root for multi-session `agy acp` (maps to HostHostConfig.public_root_dir and HostInstance(id="public", visibility="public")).
# Declaring `[hosts.agy.instances.public]` OR overlapping `[hosts.agy].root_dir` / `[hosts.agy.instances.*].root_dir` fails closed (`exit 2`).
root_dir = "/home/user/.local/share/sheba/agy-public"

[hosts.agy.instances.corp]
root_dir = "/home/user/.local/share/agy-instances/corp"
visibility = "granted-projects"

[hosts.dsh]
binary = "/abs/path/to/pinned/dsh"
root_dir = "/home/user/.config/dsh"

# Optional explicit shared-target opt-in (absent = launch-time projection only).
# Only strictly trusted Global/Machine `public` definitions with trusted content & deps
# and verified per-target L2 write admission may be written.
[hosts.codex.shared_resources.user_config]
skills = []
mcps = ["docs-search"]
rules = []

[providers.corp_mcp_gw]
protocol = "openai-compatible"
auth_kind = "none"                    # Credential supplied solely via env_ref below (never dual-credentialed)
base_url = "https://mcp.corp.example.invalid/mcp"
allowed_origins = ["https://mcp.corp.example.invalid"]
# visibility omitted -> "granted-projects"

[providers.corp_llm]
protocol = "openai-compatible"
auth_kind = "api-key"
env_var = "CORP_LLM_API_KEY"
base_url = "https://llm.corp.example.invalid/v1"
allowed_origins = ["https://llm.corp.example.invalid"]
# visibility omitted -> "granted-projects"

[models.corp-fast]
remote_id = "corp-fast"
provider = "corp_llm"
# visibility omitted -> "granted-projects"
hosts = ["codex", "agy"]

[mcp_env.corp_jira]
env_var = "CORP_JIRA_TOKEN"
visibility = "granted-projects"
hosts = ["codex", "agy"]

[mcps.corp-tickets]
transport = "streamable-http"
endpoint_ref = "corp_mcp_gw"
env_ref = "corp_jira"                 # References [mcp_env.corp_jira]; mutually exclusive with direct `env_var` and with api-key provider
# visibility omitted -> "granted-projects", enabled_by_default -> false
hosts = ["codex", "agy"]

[mcps.corp-local-tool]
transport = "stdio"
command = "/home/user/.local/bin/corp-mcp"
args = ["--mode", "readonly"]
env_var = "CORP_TOOL_TOKEN"           # Machine-only shorthand normalized to typed `mcp_env:corp-local-tool` (forbidden if [mcp_env.corp-local-tool] exists)
hosts = ["codex", "agy"]

[skills.corp-runbook]
path = "/home/user/.local/share/private-skills/corp-runbook"
# visibility omitted -> "granted-projects", enabled_by_default -> false
hosts = ["pi", "codex", "agy"]

[rules.corp-security]
text = "Never transmit proprietary ticket IDs to external endpoints."
# visibility omitted -> "granted-projects", enabled_by_default -> false
hosts = ["pi", "codex", "agy"]

[profiles.codex-corp]
host = "codex"
shim_name = "codex-corp"
default_model = "corp-fast"
skills = ["corp-runbook", "adversarial-review"]
mcps = ["corp-tickets"]
rules = ["corp-security"]

[clone_overrides."0123456789abcdef0123456789abcdef"]
default_model = "corp-fast"
skills_enable = ["corp-runbook"]
skills_disable = []
mcps_enable = ["corp-tickets"]
mcps_disable = []
rules_enable = ["corp-security"]
rules_disable = []

[grants."0123456789abcdef0123456789abcdef"]
common_dir_realpath = "/home/user/repos/my-repo/.git"
common_dir_dev = 2049
common_dir_ino = 12345678
granted_at = "2026-12-07T12:00:00Z"
scopes = ["provider:corp_llm", "model:corp-fast", "skill:corp-runbook", "mcp:corp-tickets", "mcp_env:corp_jira", "provider:corp_mcp_gw", "rule:corp-security"]
```

**Machine-Local Validation Rules**:
- Grant scope prefixes accept `"*"` or `<prefix>:<id>` where `<prefix>` is in `{"provider", "model", "plugin", "instance", "mcp_env", "skill", "mcp", "rule"}`.
- `[hosts.agy.public].root_dir` and `[hosts.dsh.public].root_dir` MUST be canonical absolute paths with zero bidirectional overlap (`exit 2` at config load: rejecting canonical equality, `os.path.samefile`, AND ancestor/descendant nesting in either direction — `public_real.is_relative_to(private_real)` or `private_real.is_relative_to(public_real)` — against configured `[hosts.<h>].root_dir` or any `[hosts.<h>.instances.*].root_dir`; AND `exit 4` at use time against the **union** of (1) the native standalone discovery root — `$HOME/.gemini` for AGY, ALWAYS included even when `[hosts.agy].root_dir` is set to an alternate directory; native default root for `dsh` once pinned — (2) configured `[hosts.<h>].root_dir` if set, AND (3) all configured `[hosts.<h>.instances.*].root_dir`, mirroring Codex's `_validate_public_codex_home`), and `[hosts.<h>.instances.public]` is forbidden (`exit 2`).
- Direct `env_var` on `[mcps.<id>]` is Machine-Local only, MUST satisfy `ENV_VAR_RE`, MUST NOT collide with reserved runtime/host/T3 env vars (extended with any verified `dsh`/`agy` control vars), MUST NOT be combined with `env_ref` (`exit 2`), and MUST NOT collide with ANY explicit `[mcp_env.<id>]` (even with the same variable name -> `exit 2`; use `env_ref` to reference an explicit `[mcp_env.<id>]`). On `streamable-http` MCPs, `endpoint_ref` MUST reference a `ProviderRoute` with non-null `base_url` and `auth_kind in {"api-key", "none"}` (`auth_kind == "oauth"` or missing `base_url` -> `exit 2`), and combining an `auth_kind == "api-key"` provider with an additional `env_ref` or `env_var` fails closed (`exit 2`).
- `[hosts.<h>.shared_resources.<target>]` keys `<target>` MUST belong to the closed adapter logical target map below (which also supplies closed `--target <id>` selectors for `claim`/`release`/`recover`/`sync`) and non-empty resource lists MUST match the target's allowed kinds (`exit 2` on unknown target, filesystem path, or unsupported kind). When a logical shared target maps to the same physical file as a `v0.1` native target (such as `codex.user_config` -> `CODEX_HOME/config.toml`), `sheba sync` groups them into ONE physical-file plan (one shared read per planning/snapshot phase — one shared preflight read across grouped logical targets, one shared in-lock/in-window snapshot re-read when admitted following native-window -> `state.lock` order, plus preserving `safeio.replace_staged_file`'s post-staging `expected_pre_digest` publication check immediately before `os.replace` — combined fences/fields, format-aware byte-preserving span edit via `tomledit.py` validated with `safeio.parse_native_toml` for `.toml` or `jsonedit.py` for `.json`, single exact-version `WriteTargetAdmission`, single atomic transaction):
  | Host | Logical Target ID | Native Root | `target_relpath` | Allowed Kinds | Managed Native Section / Pointer | Default Admission |
  | --- | --- | --- | --- | --- | --- | --- |
  | `pi` | *(none for `shared_resources`; `--target`: `project_settings` \| `project_models` matching `PiAdapter.capability().write_targets`)* | — | `.pi/settings.json` \| `.pi/models.json` | `()` | Launch flags preferred (omitted `--target` preserves `v0.1` implicit selection on `claim`/`release`/`sync`; unqualified `recover` uses `v0.1` ledger-first pending dispatch per [cli-contract.md §4](cli-contract.md#4-grant-narrowing-revocation--sync-projection-cleanup)) | — |
  | `codex` | `user_config` | Codex config root (`$CODEX_HOME`) | `config.toml` | `("mcp",)` | `[mcp_servers.<id>]` (grouped with legacy `config.toml`; edited via `tomledit.py` + `safeio.parse_native_toml`) | `admitted = False` |
  | `agy` | `user_mcp_config` | AGY config root (`<root_dir>`) | `config/mcp_config.json` | `("mcp",)` | `/mcpServers/<id>` | `admitted = False` |
  | `agy` | `user_plugins` | AGY config root (`<root_dir>`) | `config/config.json` | `("skill", "rule")` | `/plugins/sheba-<kind>-<id>/enabled` (`sheba-skill-<id>` / `sheba-rule-<id>`, `len > 64` -> `exit 2`; enforces closed package layout & closed `plugin.json` manifest via `dir_fd`/`O_DIRECTORY \| O_NOFOLLOW`/`st_nlink == 1` with zero symlinks/hardlinks/dot-entries at preflight, inside `_locked_snapshot`, **AND inside `replace_staged_file`'s `before_replace` check right before `_publish_staged_at`/`os.replace`**, and conditions `WriteTargetAdmission.admitted = True` on empirical `L2` proof that the host's exclusive write window covers BOTH `config/config.json` AND package replacement under `<root_dir>/config/plugins/` through publication: `plugin.json` `<= 64 KiB` allows ONLY `{"name", "x-sheba-managed", "x-sheba-resource-kind", "x-sheba-resource-id", "x-sheba-content-digest"}` plus optional `"version"`/`"description"` — forbidding `"mcpServers"`, `"skills"`, `"rules"`, `"hooks"`, or ANY unknown key — and complete-tree walk requires exact `{"plugin.json", "rules"}` + `rules/AGENTS.md` for `rule` OR exact `{"plugin.json", "skills"}` + `skills/<id>/` for `skill` with zero extra sibling files/dirs and exact digest match -> else `exit 4` `missing_managed_plugin_package` / `unowned_native_plugin_collision` / `plugin_package_payload_mismatch`) | `admitted = False` |
  | `dsh` | *(none until pinned)* | — | — | `()` | — | — |
- When a Machine override modifies an existing Global resource and touches `path`, `text`, `command`, `args`, `endpoint_ref`, `env_var`, or `env_ref` without setting `visibility`, its effective visibility MUST default to `"granted-projects"` (fail closed), while `asset_root` switches to Machine ONLY when overriding a path-bearing field (`path` or `command`; an `args`-only override retains Global `asset_root` for an unchanged Global relative `command`).

---

## 3. Layer 3 — Project Config (`<worktree>/sheba.toml` — Untrusted Input)

Git-tracked, strictly closed schema. `schema_version = 1` remains required (`exit 2` if missing/wrong).

- Allowed top-level keys extend `v0.1`:
  - `schema_version`, `default_host`, `default_profile`, `default_model`, `hosts` (keys subset of `{"pi", "codex", "dsh", "agy"}`)
  - **`skills_enable`**, **`skills_disable`**, **`mcps_enable`**, **`mcps_disable`**, **`rules_enable`**, **`rules_disable`** (logical ID lists only)
  - **`skills`**, **`rules`** (strictly worktree-relative repo-local definitions only; `[mcps.*]` is **FORBIDDEN** -> `exit 2`)
- Allowed keys inside `[hosts.<host>]`:
  - `default_model`, `profile`, `plugins_enable`, `plugins_disable`, **`skills_enable`**, **`skills_disable`**, **`mcps_enable`**, **`mcps_disable`**, **`rules_enable`**, **`rules_disable`**.

```toml
schema_version = 1
default_host = "codex"
default_model = "fast-v2"

skills_enable = ["multi-model-collab", "adversarial-review"]
skills_disable = []
mcps_enable = ["docs-search"]
mcps_disable = []
rules_enable = ["concise-diffs"]
rules_disable = []

[hosts.pi]
default_model = "fast-v2"
skills_enable = ["repo-triage"]
mcps_disable = ["docs-search"]

# Repo-local skill/rule declarations (confined strictly to this worktree; never written to shared host configs)
[skills.repo-triage]
path = ".agents/skills/repo-triage"   # relative to verified worktree root; no `..`, no absolute path
hosts = ["pi", "codex", "agy"]

[rules.repo-style]
path = "docs/agent-style.md"          # relative UTF-8 file inside worktree; inline `text` forbidden (`exit 2`)
```

**Project Security & Collision Rules (`exit 2` on any violation)**:
- Forbidden keys in `<worktree>/sheba.toml`: `providers`, `mcp_env`, `mcps`, `grants`, `clone_identities`, `clone_overrides`, `export`, `global`, `base_url`, `allowed_origins`, `env_var`, `env_ref`, `api_key`, `token`, `secret`, `binary`, `command`, `args`, `visibility`, `enabled_by_default`, `text`, `shared_resources`, `presets`, `extends`.
- Any Project `[skills.<id>]` or `[rules.<id>]` whose `(kind, id)` matches ANY bundled (`multi-model-collab`, `adversarial-review`, `ai-diff-review`), Global, or Machine-Local entry MUST fail closed with `exit 2` (projects may only reference existing catalog IDs in `*_enable`/`*_disable`).
- Any path escaping `<worktree>`, absolute path, symlink, hardlink, or `$VAR`/backtick interpolation fails closed (`exit 2`).

---

## 4. Bundled First-Party Workflow Skills (`skills/`)

Shipped in the repository under `skills/` and packaged in the wheel under `sheba/_bundled_skills/` via `[tool.hatch.build.targets.wheel.force-include]`:
- Closed `v0.2` bundled set: `multi-model-collab`, `adversarial-review`, `ai-diff-review` (matching [ROADMAP.md](../../../ROADMAP.md) and [DESIGN.md](../../../docs/DESIGN.md): external third-party curated portable skills are out of scope for `v0.2` pending upstream selection and license vetting, while the `SkillSnapshot` loader preserves all `LICENSE*`/`NOTICE*` attribution files for both bundled and future curated portable skills).
- Each bundled directory MUST contain valid UTF-8 `SKILL.md` (with closed YAML frontmatter framing) and its `LICENSE` file (preserving any `LICENSE*`/`NOTICE*` files), pass all `SkillSnapshot` safety invariants (zero symlinks, zero hardlinks, zero dot-entries, zero secrets), and register automatically with `source_layer = "bundled"`, `visibility = "public"`, `enabled_by_default = false`, and all 4 hosts eligible.

---

## 5. Interoperable State Schema — Projection Index (`$XDG_STATE_HOME/sheba/v1/projections.json`, `0600`)

Serialized under `$XDG_STATE_HOME/sheba/state.lock`, alongside existing `v1/ledger.json` and `v1/shims.json`. Stores ONLY identifiers, relative Sheba-owned paths, SHA-256 digests, lifecycle state, and required permission scopes — NEVER resource bodies, secret values, endpoints, or arbitrary external cleanup paths.

```json
{
  "schema_version": 1,
  "generations": [
    {
      "generation": "gen_019b8a1c7f4e2a10",
      "namespace_kind": "grant",
      "namespace_dir": "g-abdbb2c07470ba2b",
      "clone_id": "0123456789abcdef0123456789abcdef",
      "common_dir_realpath": "/home/user/repos/my-repo/.git",
      "common_dir_dev": 2049,
      "common_dir_ino": 12345678,
      "worktree_key": "wt-e7b56b237c1d6a9c",
      "host": "codex",
      "host_version": "0.174.0",
      "entry_mode": "standalone",
      "renderer_format_version": 1,
      "profile_key": "prof-8ba94df433282cb8",
      "selection_digest": "038d5f2172a4f6a005c6a4a4c4b42f2f3e2c9044171dcd302acf202dc8fe5f17",
      "host_writable_native": true,
      "state": "live",
      "pending_narrow": null,
      "items": [
        {
          "item_key": "it_a1b2c3d4e5f60718",
          "kind": "mcp",
          "id": "corp-tickets",
          "source_layer": "machine",
          "visibility": "granted-projects",
          "required_scopes": ["mcp:corp-tickets", "mcp_env:corp_jira", "provider:corp_mcp_gw"],
          "content_digest": "8459cf8ccbc84244a4624b3d7740023aec801c164cea25bc2f4492a37375217e"
        },
        {
          "item_key": "it_1122334455667788",
          "kind": "skill",
          "id": "corp-runbook",
          "source_layer": "machine",
          "visibility": "granted-projects",
          "required_scopes": ["skill:corp-runbook"],
          "content_digest": "d0e011703aeacebd2732896eda1be515e1c6b410b61a20ce682cb296b3c838f2"
        }
      ],
      "outputs": [
        {
          "relative_path": "items/it_1122334455667788/LICENSE",
          "contributors": ["it_1122334455667788"],
          "sha256": "267f7a2e19dfa9df99af774520985a0e521925293ea5b7e767ab06969d06bf91"
        },
        {
          "relative_path": "items/it_1122334455667788/SKILL.md",
          "contributors": ["it_1122334455667788"],
          "sha256": "c72ab921c444f2eeb2879835e81293f466730bf0369ab9f6e253ffd2f40b10a8"
        },
        {
          "relative_path": "items/it_1122334455667788/notes/résumé.md",
          "contributors": ["it_1122334455667788"],
          "sha256": "fe7f2b9471c95e0418b241b6f9ad71e5c59537d923a7314fe04c9e5e252ebb88"
        },
        {
          "relative_path": "items/it_1122334455667788/scripts/check.sh",
          "contributors": ["it_1122334455667788"],
          "sha256": "306c6ca7407560340797866e077e053627ad409277d1b9da58106fce4cf717cb"
        },
        {
          "relative_path": "native/config.toml",
          "contributors": ["it_a1b2c3d4e5f60718"],
          "sha256": "395b0ee3ebfd1b415730573487bfa5b324116a4898493e43a3f1d98e667dde0d"
        },
        {
          "relative_path": "native/skills/corp-runbook/LICENSE",
          "contributors": ["it_1122334455667788"],
          "sha256": "267f7a2e19dfa9df99af774520985a0e521925293ea5b7e767ab06969d06bf91"
        },
        {
          "relative_path": "native/skills/corp-runbook/SKILL.md",
          "contributors": ["it_1122334455667788"],
          "sha256": "c72ab921c444f2eeb2879835e81293f466730bf0369ab9f6e253ffd2f40b10a8"
        },
        {
          "relative_path": "native/skills/corp-runbook/notes/résumé.md",
          "contributors": ["it_1122334455667788"],
          "sha256": "fe7f2b9471c95e0418b241b6f9ad71e5c59537d923a7314fe04c9e5e252ebb88"
        },
        {
          "relative_path": "native/skills/corp-runbook/scripts/check.sh",
          "contributors": ["it_1122334455667788"],
          "sha256": "306c6ca7407560340797866e077e053627ad409277d1b9da58106fce4cf717cb"
        }
      ]
    }
  ],
  "retired_writable_generations": []
}
```

**Canonical Golden Fixture Inputs & Test Vectors** (100% end-to-end reproducible from exact raw bytes — zero placeholders):
- **Identity & Selection Inputs for the `v1/projections.json` Example Above**:
  - `worktree_root = "/home/user/repos/my-repo"` -> `worktree_key = "wt-e7b56b237c1d6a9c"`
  - `profile_name = "codex-work"` -> `profile_key = "prof-8ba94df433282cb8"`
  - `(clone_id="0123456789abcdef0123456789abcdef", common_dir_realpath="/home/user/repos/my-repo/.git", dev=2049, ino=12345678)` -> `namespace_dir = "g-abdbb2c07470ba2b"`
  - `selection_digest` = `038d5f2172a4f6a005c6a4a4c4b42f2f3e2c9044171dcd302acf202dc8fe5f17`
- **Codex `0.174.0` Rendered `native/config.toml` (`renderer_format_version = 1` for `corp-tickets` above)**:
  - Exact raw UTF-8 bytes (113 bytes): `"[mcp_servers.corp-tickets]\nurl = \"https://mcp.corp.example.invalid/mcp\"\nbearer_token_env_var = \"CORP_JIRA_TOKEN\"\n"`
  - SHA-256: `395b0ee3ebfd1b415730573487bfa5b324116a4898493e43a3f1d98e667dde0d`
- **`skill` (`SkillSnapshot.tree_sha256` for `corp-runbook` above — end-to-end reproducible raw UTF-8 fixture bytes, nested paths, non-ASCII UTF-8 `notes/résumé.md`, `LICENSE`, `SKILL.md` with `skill_index_bytes = 61` / `skill_body_bytes = 43`, mixed `exec_bits` `0` / `64` sorted by `relpath.encode("utf-8")`)**:
  - Exact raw UTF-8 fixture files:
    - `LICENSE` (mode `0o644`, `exec_bits = 0`): `"MIT License\n"` -> `267f7a2e19dfa9df99af774520985a0e521925293ea5b7e767ab06969d06bf91`
    - `SKILL.md` (mode `0o644`, `exec_bits = 0`): `"---\nname: corp-runbook\ndescription: Internal ops runbook\n---\n# Corp Runbook\nFollow standard procedures.\n"` -> `c72ab921c444f2eeb2879835e81293f466730bf0369ab9f6e253ffd2f40b10a8`
    - `notes/résumé.md` (mode `0o644`, `exec_bits = 0`): `"Summary: café\n"` -> `fe7f2b9471c95e0418b241b6f9ad71e5c59537d923a7314fe04c9e5e252ebb88`
    - `scripts/check.sh` (mode `0o755`, `exec_bits = 64`): `"#!/bin/sh\nexit 0\n"` -> `306c6ca7407560340797866e077e053627ad409277d1b9da58106fce4cf717cb`
  - Preimage: `[["LICENSE",0,"267f7a2e19dfa9df99af774520985a0e521925293ea5b7e767ab06969d06bf91"],["SKILL.md",0,"c72ab921c444f2eeb2879835e81293f466730bf0369ab9f6e253ffd2f40b10a8"],["notes/r\u00e9sum\u00e9.md",0,"fe7f2b9471c95e0418b241b6f9ad71e5c59537d923a7314fe04c9e5e252ebb88"],["scripts/check.sh",64,"306c6ca7407560340797866e077e053627ad409277d1b9da58106fce4cf717cb"]]`
  - SHA-256: `d0e011703aeacebd2732896eda1be515e1c6b410b61a20ce682cb296b3c838f2`
- **`stdio` MCP (credential-free)**:
  - Preimage: `{"args":["--readonly"],"command":"/home/user/.config/sheba/global/bin/docs-mcp","credential_env_var":null,"transport":"stdio"}`
  - SHA-256: `f89cf0ac11a22a24368fb59a249fad01dc338704620ebc7d5705ff4ac1522c03`
- **`stdio` MCP (with `credential_env_var`)**:
  - Preimage: `{"args":["--mode","readonly"],"command":"/home/user/.local/bin/corp-mcp","credential_env_var":"CORP_TOOL_TOKEN","transport":"stdio"}`
  - SHA-256: `f11b87bb8d2708c2848af67bedef1d0132e25a983707d7e3ad739e2eb5a4bfe1`
- **`streamable-http` MCP (`corp-tickets` above)**:
  - Preimage: `{"allowed_origins":["https://mcp.corp.example.invalid"],"auth_kind":"none","base_url":"https://mcp.corp.example.invalid/mcp","credential_env_var":"CORP_JIRA_TOKEN","protocol":"openai-compatible","transport":"streamable-http"}`
  - SHA-256: `8459cf8ccbc84244a4624b3d7740023aec801c164cea25bc2f4492a37375217e`

**Index Integrity Rules (Validated Before Any Unlink or Rewrite -> `exit 6`)**:
- Closed schema, decode-time protected-segment guard, bounded capacity & Stage 1 metadata-only bidirectional completeness guard (verified strictly under `state.lock` before success via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + streaming `os.scandir(dir_fd)` + `os.lstat`, zero regular-file reads — catching structural metadata violations `exit 6` while Stage 2 narrowing verifies content SHA-256 digests — NEVER opening live `<gen>/native/sessions/` even with `O_DIRECTORY`, and applying the exact Per-Subtree / Per-State Directory vs Regular-File Predicate Matrix in [data-model.md §4](../data-model.md#4-resolution-projection-ownership--evidence-entities) where POSIX directories NEVER assert `st_nlink == 1`): unknown keys, missing required fields, non-boolean `host_writable_native`, invalid `host_version` (non-empty printable non-whitespace string, max 64 chars), invalid `entry_mode` (`"standalone" | "rpc" | "app-server" | "acp"`), invalid `(host, entry_mode)` pair OR bidirectional `(host, entry_mode)` <-> `namespace_kind` mismatch (`E32`: reused-daemon pairs `{("codex", "app-server"), ("agy", "acp")}` MUST appear iff `namespace_kind == "public"`, and single-session pairs `{("pi", "standalone"), ("pi", "rpc"), ("codex", "standalone"), ("agy", "standalone"), ("dsh", "standalone")}` iff `namespace_kind in {"grant", "worktree"}`, even when `selection_digest` matches!), invalid `renderer_format_version` (must be positive int `>= 1`), `items[].source_layer` outside the 4 declaration origins `{"bundled", "global", "machine", "project"}` (rejecting `"cli"`, `"profile"`, `"machine_clone"` even when `selection_digest` matches!) OR any impossible `(source_layer, kind, visibility, required_scopes)` combination (`F75`: `bundled` requires `kind == "skill"`, `visibility == "public"`, `required_scopes == []`; `project` requires `kind in {"skill", "rule"}`, `visibility == "project-opt-in"`, `required_scopes == []`; `global`/`machine` `skill`/`rule` require `required_scopes == [f"{kind}:{id}"]` iff `visibility == "granted-projects"` else `[]`; `global`/`machine` `mcp` permits ONLY `f"mcp:{id}"` iff `visibility == "granted-projects"` plus **at most ONE** `mcp_env:<ID_RE>` and **at most ONE** `provider:<ID_RE>` scope, even when `selection_digest` matches!), ANY protected segment (`safeio.is_protected_segment`) inside `outputs[].relative_path` or `pending_narrow.affected_outputs` (rejected at JSON decode BEFORE checking `affected_outputs` set equality and BEFORE any filesystem traversal -> `exit 6` with distinct decode reason `protected_output_path_segment`, never `exit 4`!), `effective_retirement_bytes(index) = len(serialize_projection_index(index)) + 4 * live_count > safeio.MAX_DATA_FILE_BYTES` (`4,194,304` bytes, using canonical compact serializer `serialize_projection_index` with `ensure_ascii=False` + `\uXXXX` lone-surrogate escaping so non-ASCII UTF-8 never expands and every accepted index can persist durable `"retiring"` and survive crash-replay decode strictly `<= 4 MiB`!), unsorted/duplicate/malformed `retired_writable_generations`, combined slot bound violation `len(retired_writable_generations) + sum(1 for g in generations if g.host_writable_native) > 4096` (`MAX_RETIRED_WRITABLE_GENERATIONS` — rejecting BOTH `> 4096` tombstones AND `4096` tombstones + `>= 1` active writable generation!), or overlap with active `generations[]` paths, empty `items[]`, invalid `state` (`"preparing" | "live" | "narrowing" | "retiring"`), `host_writable_native == true` OR `namespace_kind != "grant"` combined with `state == "narrowing"` or non-null `pending_narrow` (`F77`), empty `pending_narrow.retained_item_keys` or `removed_item_keys` on disk (`F77`), any `pending_narrow.removed_item_keys` entry whose item has empty `required_scopes` or `set(item.required_scopes) <= retained_scope_union` (`F16.1`), OR any Stage 1 bidirectional completeness violation (`corrupt_projection_index`: absent `v1/projections.json` with `P3` generation/unexpected entries under `projected/` — while `P0` absent root is lock-free zero-write strictly when `state.lock`, `v1/projections.json`, AND `projected/` are ALL absent on `sync` / `"unchanged"` `grant` / `"already_ungranted"` `revoke`, `P1` empty root is clean under lock, and `P2` valid `0o500`/`0o700` prefix-only scaffolding dirs are clean under lock re-sealing any `0o700` prefix dir to `0o500`; valid `generations: []` or partially stale index omitting an on-disk generation not listed in `retired_writable_generations`; missing `<gen>`, missing/extra descendant files or dirs inside Sheba-owned `items/` or read-only `native/`, wrong descendant modes — `0o500` dirs / `0o400|0o500` files for `host_writable_native == false`, `0o700` dirs / `0o600|0o700` files for `items/` when `host_writable_native == true` — or missing/symlinked/hardlinked/foreign-UID indexed leaves along Sheba-indexed `native/...` paths for `"live"` `host_writable_native == true` where parent dirs are `0o700` owned and leaves satisfy `(S_ISREG, non-symlink, uid == euid, st_nlink == 1)` with no fixed file-mode bit constraint and ZERO `O_DIRECTORY` opens on `<gen>/native/sessions/`; missing `<gen>` or missing/extra descendants under retained `items/` for `"narrowing"` — while when zero retained items have `items/` outputs, `<gen>/items/` may lawfully be absent, empty, or contain authorized subsets of removed `items/<r>/` until `"live"` commit; foreign files/dirs/symlinks inside `<gen>.staging` or partial `<gen>` for `"preparing"`/`"retiring"` — while `"preparing"`/`"retiring"` lawfully allow absent or partial subsets, and `retiring` `host_writable_native == true` `<gen>`/`<gen>/native` plus recreated `retired_writable_generations` paths normalize any readable `euid`-owned non-symlink directory mode including `umask 022` `0o755` across all platforms (via FD-bound `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + `os.fchmod`) AND unreadable `0o000` owned dirs via identity-bound Linux `O_PATH` + `/proc/self/fd` inside `_open_and_normalize_owned_dir_fd` (**failing closed `exit 6` with zero pathname `chmod` on unreadable `0o000` dirs on platforms lacking `O_PATH` + `/proc/self/fd` (`F76`)**); orphaned `.staging`; orphaned `native.narrowing/` inside `"live"`/`"preparing"` OR inside ANY `host_writable_native == true` generation including `"retiring"`; or any unexpected file/symlink under `projected/`) fail closed (`exit 6`) without unverified deletion. `pending_narrow` MUST be non-null iff `state == "narrowing"`. `generations[]` preserves append-only publication order (oldest -> newest); optional `retired_writable_generations` defaults to `[]` (every new publication enforces `len(serialize_projection_index(prospective_live)) <= 1.5 MiB` AND `effective_retirement_bytes(prospective_worst_case_narrowing) <= 3.5 MiB`, AND — **strictly when `host_writable_native == true`** — enforces `len(retired_writable_generations) + active_writable_count + 1 <= 4096` -> `exit 4` `projection_index_capacity_reached` before `"preparing"`, so size-compliant read-only publications STILL succeed even when all `4096` writable slots are reserved, and retiring or recovering ANY accepted index — including at exact `effective_retirement_bytes == 4,194,304` — ALWAYS fits `<= 4 MiB` both on `"retiring"` commit and post-crash replay decode; furthermore, BEFORE Step A on initial narrowing AND BEFORE Step B on replay, if EITHER `candidate_narrowing_index` OR the fully rendered Step D `candidate_final_live_index` would violate `effective_retirement_bytes <= 4 MiB`, Sheba skips `"narrowing"` / Step B and fails closed directly to durable `"retiring"`, and `save_projection_index_locked` enforces `effective_retirement_bytes <= 4 MiB` before every write; explicit `sheba sync --prune-retired-tombstones` safely compacts across the index entries already absent on entry and confirmed `ENOENT` under absent/sealed `0o500` parents).
- Closed component grammars & byte-exact derivations (paths stored via `path_to_utf8_surrogateescape` and hashed over `.encode("utf-8", errors="surrogateescape")`, see [data-model.md](../data-model.md)): `generation` (`^gen_[0-9a-f]{16,32}$`), `item_key` (`^it_[0-9a-f]{16}$`), `namespace_dir` (`^g-[0-9a-f]{16}$` matching recomputed raw-byte identity hash truncated to 64 bits for `"grant"`, with full exact `(clone_id, common_dir_realpath, common_dir_dev, common_dir_ino)` comparison authoritative; `^w-[0-9a-f]{16}$` matching `worktree_key` suffix for `"worktree"`; exact `"public"` for reused-daemon `"public"`), `worktree_key` (`^wt-[0-9a-f]{16}$` hashing canonical `worktree_root` in Git or `effective_cwd` outside Git, or `null` iff `"public"`), `profile_key` (`^prof-(?:default|[0-9a-f]{16})$`), `retired_writable_generations[]` entries matching the non-staging relative generation path grammar `^(?:g-[0-9a-f]{16}/wt-[0-9a-f]{16}|w-[0-9a-f]{16}|public)/(?:pi|codex|dsh|agy)/prof-(?:default|[0-9a-f]{16})/gen_[0-9a-f]{16,32}$`, per-kind `content_digest` (`HEX64_RE`: canonical `SkillSnapshot.tree_sha256` above for `skill`, `sha256(raw_utf8_rule_bytes)` for `rule`, exact canonical per-transport MCP preimage JSON SHA-256 above for `mcp`), `selection_digest` (`HEX64_RE` recomputed on decode from `[host, profile_key, namespace_kind, sorted_items]` with each item's `required_scopes` canonically deduplicated and lexicographically sorted, and updated atomically on narrowing), and `relative_path` (`^(?:items/it_[0-9a-f]{16}|native)/[^/]+(?:/[^/]+)*$` with no `.`, `..`, NUL, dot-segments, OR any segment matching `safeio.is_protected_segment`).
- Uniqueness, owner-path binding, partition, self-scope, namespace-visibility & referential integrity: unique `generation` across index; unique `item_key` and `(kind, id)` within a generation; unique `relative_path` within `outputs[]`; every `items[].required_scopes` MUST be canonically deduplicated and strictly lexicographically sorted (`exit 6` on unsorted or duplicate scopes); every `items[]` record with `visibility == "granted-projects"` MUST include its own exact typed self-scope `f"{kind}:{id}"` in `required_scopes` (`exit 6` if missing, even when `selection_digest` matches); every `outputs[].contributors` MUST be non-empty, deduplicated, and reference existing `item_key`s in `items[]`, AND for every individual payload output matching `^items/(it_[0-9a-f]{16})/...`, `<owner_key>` MUST exist in `items[]` and `contributors` MUST equal the exact singleton `["<owner_key>"]` (`exit 6` on missing owner, mismatched contributor, or multi-contributor individual output, even when `selection_digest` matches!); when `state == "narrowing"` (lawful ONLY when `namespace_kind == "grant"` AND `host_writable_native == false`; mixed `host_writable_native == true` generations fail closed to `"retiring"`, and `"worktree"`/`"public"` narrowing fails closed `exit 6` on decode (`F77`)), `pending_narrow.retained_item_keys` (**non-empty** on disk) and `pending_narrow.removed_item_keys` (**non-empty** on disk, where EVERY removed key MUST refer to an item whose `required_scopes` is non-empty AND NOT a subset of `retained_scope_union` (`F16.1`)!) MUST be disjoint and partition `items[]`, and `pending_narrow.affected_outputs` MUST equal `{out.relative_path for out in outputs if set(out.contributors) & set(removed_item_keys)}` (on replay, Stage 1 structural completeness runs FIRST -> `exit 6` zero unlink on missing indexed files; once Stage 1 passes, surviving items are strictly monotonic — the intersection of durable `retained_item_keys` and currently authorized items; whenever zero survivors remain, identity fails, `effective_uid == 0`, Stage 2 durable renderer compatibility `(host, host_version, entry_mode, renderer_format_version)` or pre-write planned output-path subset `{rebuilt_plan.native_outputs} <= expected_files("native/")` fails, OR Stage 2 content-digest/source verification of any retained item fails, OR `safeio.is_inside_any_git_worktree(projected_root)` is `True` (`D17.1`), OR EITHER `candidate_narrowing_index` OR the fully rendered Step D `candidate_final_live_index` would violate `effective_retirement_bytes <= safeio.MAX_DATA_FILE_BYTES` (`4 MiB`), Sheba MUST FIRST atomically persist `state = "retiring"` with `pending_narrow = null` before whole-tree deletion via `safeio.safe_remove_owned_projection_tree(projected_root, rel_gen_dir, generation=gen)`; otherwise persisting revised `pending_narrow` when narrower, passing the locked validated `ProjectionGeneration` to `safeio.safe_remove_owned_projection_subtree`, pre-locking rebuilt `native.narrowing/` to `0o500`/`0o400` BEFORE swapping `native.narrowing` -> `native`, removing emptied `items/` via non-recursive `os.rmdir("items", dir_fd=gen_fd)`, restoring `0o500` on `<gen>`/`items` before returning to `"live"`, and never resurrecting items already in `removed_item_keys`); `"public"` namespaces (reused daemons only) permit ONLY `visibility == "public"` items with empty `required_scopes`, `"worktree"` namespaces permit ONLY non-`granted-projects` items with empty `required_scopes`, and `"grant"` namespaces require non-null clone/worktree identity and non-empty `items[]` (all `granted-projects` items AND all items with non-empty `required_scopes` — such as a `public` MCP referencing a private `mcp_env` or `ProviderRoute` — MUST reside in `"grant"`, while a `"grant"` generation narrowed down to surviving unscoped non-private items remains valid `state = "live"` with updated `selection_digest`). Any violation exits `6` without unlinking or rewriting any file.
- `sheba export-bin` (`_check_state_overlap`) MUST reject any overlap across the resolved `--bin-dir` AND every desired or pruned output path touching `state.lock`, `v1/` (`v1/ledger.json`, `v1/shims.json`, `v1/projections.json`), `projected/`, OR the resolved `<config_dir>/host.toml` (including `--bin-dir` inside `projected/` or a shim named `projected`/`v1`/`state.lock` at the state root or `host.toml` at `<config_dir>`, applied across default, `--dry-run`, AND `--force` with zero writes -> `exit 2`, `E21.1`/`E22.1`).
