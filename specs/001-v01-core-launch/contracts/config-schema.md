# Configuration & State Schema Contracts (`v0.1`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **Authoritative Design**: [DESIGN.md](../../../docs/DESIGN.md)

All TOML inputs enforce **closed schemas**: unknown top-level or nested keys MUST fail closed with `exit 2`. Missing referenced logical IDs (`model`, `provider`, `profile`, `plugin`, `instance_id`) MUST fail with `exit 3`. Within any single layer, declaring the same plugin ID in both `plugins_enable` and `plugins_disable` MUST fail with `exit 2`; across layers, later layers override earlier layers cleanly. Visibility across transitive dependencies (`Profile` -> `ModelBinding` -> `ProviderRoute`, `HostInstance`, enabled `PluginDeclaration`s) is evaluated **conjunctively per item**: explicitly selecting a `ModelBinding` (or `ProfileConfig`) inside one of the 3 authorized opt-in sources (`<worktree>/sheba.toml`, `[clone_overrides.<clone_id>]`, or active `ProfileConfig`) satisfies `project-opt-in` for that `ModelBinding` and its transitively required `ProviderRoute` / `HostInstance` (whereas bare CLI selection alone NEVER satisfies `project-opt-in` for a model or its provider -> `exit 4`, and `project-opt-in` `PluginDeclaration`s always require explicit `plugins_enable` in one of those 3 sources); independently, every `granted-projects` item in the closure requires a valid `CloneGrant` covering `"*"` or its exact typed scope (`provider:<id>`, `model:<id>`, `plugin:<id>`, `instance:<id>`, `mcp_env:<id>`).

---

## 1. Layer 1 — Global Config (`$XDG_CONFIG_HOME/sheba/global/config.toml`)

Git-tracked, zero secrets, zero machine-specific absolute paths.

```toml
schema_version = 1

[defaults]
host = "pi"
model = "fast-v2"

[model_templates.fast_v2]
remote_id = "fast-v2"
context_window = 262144
max_output_tokens = 32768
reasoning_efforts = ["low", "medium", "high"]

[providers.public_default]
protocol = "openai-compatible"
auth_kind = "none"
base_url = "https://public.example.invalid/v1"
visibility = "public"
hosts = ["pi", "codex"]

[models.fast-v2]
template = "fast_v2"
provider = "public_default"
visibility = "public"
hosts = ["pi", "codex"]

[models.fast-v2.native.pi]
disabled_thinking_levels = ["off"]

[models.fast-v2.native.codex]
reasoning_effort = "medium"

[plugins.local-pi-ext]
host = "pi"
native_ref = "ext:local-pi-ext"
visibility = "public"
enabled_by_default = false

[plugins.local-codex-plugin]
host = "codex"
native_ref = "local-codex-plugin@local-marketplace"
visibility = "project-opt-in"
enabled_by_default = false

[profiles.pi-public]
host = "pi"
shim_name = "pi-public"
default_model = "fast-v2"
plugins_enable = ["local-pi-ext"]
plugins_disable = []
arg_precedence = "caller-wins"
```

**Closed Keys**:
- Top-level allowed: `schema_version`, `defaults`, `model_templates`, `providers`, `models`, `plugins`, `profiles`.
- Reject plaintext credentials (`api_key`, `token`, `secret`, basic-auth URLs `user:pass@`), `..` escapes, or `$VAR`/backtick path interpolation (`exit 2`).

---

## 2. Layer 2 — Machine-Local Config (`$XDG_CONFIG_HOME/sheba/host.toml`, `0600`)

Never in Git. Directory MUST be `uid == euid` and `0700`; file MUST be `uid == euid`, regular file, `st_nlink == 1`, and `0600` (`exit 2` on violation). Parse errors emit redacted coordinates `local.line.<N>.column.<M>` only (never raw URLs or line contents).

```toml
schema_version = 1

[defaults]
host = "pi"
model = "fast-v2"

[global]
dir = "/home/user/.config/sheba/global"

[export]
bin_dir = "/home/user/.local/share/sheba/bin"

[hosts.pi]
binary = "/home/user/.local/bin/pi"
agent_dir = "/home/user/.pi/agent"
offline = true

[hosts.pi.instances.corp]
root_dir = "/home/user/.local/share/pi-instances/corp"
visibility = "granted-projects"

[hosts.codex]
binary = "/home/user/.local/bin/codex"
codex_home = "/home/user/.codex"

[hosts.codex.public]
# Dedicated verified public-only discovery root for Sheba-spawned reused Codex daemons.
# Closed key: `codex_home` only (maps to HostInstance(id="public", host="codex", root_dir=codex_home, visibility="public")).
# Declaring `[hosts.codex.instances.public]` collides with this reserved ID and fails closed (`exit 2`).
codex_home = "/home/user/.local/share/sheba/codex-public"

[hosts.codex.instances.corp]
root_dir = "/home/user/.local/share/codex-instances/corp"
visibility = "granted-projects"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://corp-gateway.example.invalid/v1"
allowed_origins = ["https://corp-gateway.example.invalid"]
env_var = "CORP_API_KEY"
# Omitting visibility defaults to "granted-projects" (fail closed)

[mcp_env.corp_jira]
# Minimal v0.1 MCP env metadata so `_launch` scrubs unauthorized MCP secrets
env_var = "CORP_JIRA_TOKEN"
visibility = "granted-projects"
hosts = ["pi", "codex"]

[models.corp-fast]
template = "fast_v2"
provider = "corp"
# Omitting visibility in host.toml defaults to "granted-projects"

[plugins.corp-pi-ext]
host = "pi"
native_ref = "/home/user/.local/share/pi-ext/corp/index.mjs"
# Omitting visibility in host.toml defaults to "granted-projects"
enabled_by_default = false

[profiles.corp]
host = "pi"
shim_name = "pi-corp"
default_model = "corp-fast"
instance_id = "corp"
plugins_enable = ["corp-pi-ext"]
plugins_disable = []
arg_precedence = "caller-wins"

[clone_identities."0123456789abcdef0123456789abcdef"]
# Non-authorizing clone identity record retained across `grant --revoke` so copies never hijack clone_overrides
common_dir_realpath = "/home/user/repos/my-repo/.git"
common_dir_dev = 2049
common_dir_ino = 12345678

[grants."0123456789abcdef0123456789abcdef"]
common_dir_realpath = "/home/user/repos/my-repo/.git"
common_dir_dev = 2049
common_dir_ino = 12345678
granted_at = "2026-12-01T12:00:00Z"
scopes = ["*"]

[clone_overrides."0123456789abcdef0123456789abcdef"]
default_model = "corp-fast"
profile = "corp"
plugins_enable = ["local-codex-plugin"]
plugins_disable = []
```

**Closed Keys & Rules**:
- Top-level allowed: `schema_version`, `defaults`, `global`, `export`, `hosts`, `providers`, `mcp_env`, `models`, `plugins`, `profiles`, `clone_identities`, `grants`, `clone_overrides`.
- Any `api_key`, `token`, or inline secret field MUST be rejected (`exit 2`).
- `providers.<id>.env_var` and `mcp_env.<id>.env_var` MUST NOT collide with reserved runtime, host-control, or T3-session env var names (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL`, `SHEBA_SHIM_DEPTH`, `PI_OFFLINE`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`, `T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, or any `XDG_*` / `SHEBA_*` prefix; `exit 2`).
- On host `codex`, instance ID `"public"` is reserved exclusively for `[hosts.codex.public]`; declaring `[hosts.codex.instances.public]` MUST fail closed (`exit 2`).
- Omitted `visibility` on any `host.toml` `providers`, `mcp_env`, `models`, `plugins`, or `hosts.<h>.instances` entry defaults to `"granted-projects"`.
- If `allowed_origins` is non-empty, `base_url` normalized origin MUST match an entry (`exit 2`).

---

## 3. Layer 3 — Project Config (`<worktree>/sheba.toml`)

Git-tracked, **untrusted input**.

```toml
schema_version = 1
default_host = "pi"
default_profile = "pi-public"
default_model = "fast-v2"

[hosts.pi]
default_model = "fast-v2"
profile = "pi-public"
plugins_enable = ["local-pi-ext"]
plugins_disable = []

[hosts.codex]
default_model = "fast-v2"
plugins_enable = ["local-codex-plugin"]
plugins_disable = []
```

**Closed Keys**:
- Top-level allowed: `schema_version`, `default_host`, `default_profile`, `default_model`, `hosts`.
- Under `hosts.<pi|codex>`: `default_model`, `profile`, `plugins_enable`, `plugins_disable` (logical IDs only).
- Any `base_url`, `env_var`, `api_key`, `binary`, `command`, `grants`, `allowed_origins`, `providers`, `mcp_env`, `export`, `..` escape, or unknown key MUST fail closed with `exit 2`.

---

## 4. State Artifacts (`$XDG_STATE_HOME/sheba`, dir `0700`, files `0600`)

### `v1/shims.json` (`0600`)
```json
{
  "schema_version": 1,
  "directories": {
    "/home/user/.local/share/sheba/bin": {
      "sheba-pi": {
        "name": "sheba-pi",
        "host": "pi",
        "profile": null,
        "sha256": "<64-lowercase-hex>",
        "sheba_bin": "/home/user/.local/bin/sheba"
      }
    }
  }
}
```

### `v1/ledger.json` (`0600`)
```json
{
  "schema_version": 1,
  "targets": {
    "<64-hex-sha256-of-[worktree_root,git_dir,relative_path]>": {
      "target_key": "<64-hex>",
      "worktree_root": "/home/user/repos/my-repo",
      "git_dir": "/home/user/repos/my-repo/.git",
      "relative_path": ".pi/settings.json",
      "target_dev": 2049,
      "target_ino": 987654,
      "fields": {
        "/defaultProvider": {
          "pointer": "/defaultProvider",
          "value_type": "string",
          "normalized_sha256": "<64-hex>"
        },
        "/defaultModel": {
          "pointer": "/defaultModel",
          "value_type": "string",
          "normalized_sha256": "<64-hex>"
        }
      },
      "pending": null
    }
  }
}
```
- Corrupt or schema-invalid `v1/shims.json` or `v1/ledger.json` MUST fail closed with `exit 6` (distinct from a missing `v1/ledger.json`, which invalidates prior claims and causes `sync` on existing fields to return `needs_claim` `exit 4`).
- `v1/ledger.json` NEVER stores raw mixed native file contents or plaintext secrets.
