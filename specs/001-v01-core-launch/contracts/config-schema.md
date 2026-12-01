# Configuration & State Schema Contracts (`v0.1`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **Authoritative Design**: [DESIGN.md](../../../docs/DESIGN.md)

All TOML inputs enforce **closed schemas**: unknown top-level or nested keys MUST fail closed with `exit 2`.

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

[models.fast-v2.native.pi]
disabled_thinking_levels = ["off"]

[plugins.pi-codemode]
host = "pi"
native_ref = "builtin:codemode"
visibility = "public"
enabled_by_default = true

[profiles.pi-public]
host = "pi"
shim_name = "pi-public"
default_model = "fast-v2"
plugins_enable = ["pi-codemode"]
arg_precedence = "caller-wins"
```

**Validation Rules**:
- Reject plaintext credential patterns (`api_key`, `token`, `secret`, basic-auth URLs `user:pass@`) with `exit 2`.
- Reject relative path traversal (`..`) or shell interpolation tokens (`$VAR`, `` ` ``) in path fields with `exit 2`.

---

## 2. Layer 2 — Machine-Local Config (`$XDG_CONFIG_HOME/sheba/host.toml`, `0600`)

Never in Git. Directory MUST be `uid == euid` and `0700`; file MUST be `uid == euid`, regular file, `st_nlink == 1`, and `0600` (`exit 2` on violation). Parse errors emit redacted coordinates `local.line.<N>.column.<M>` only (never raw URLs or line contents).

```toml
schema_version = 1

[global]
# Optional override path to Git-synced global dir (default: $XDG_CONFIG_HOME/sheba/global)
dir = "/home/user/.config/sheba/global"

[export]
# Optional override export dir (default: $XDG_DATA_HOME/sheba/bin)
bin_dir = "/home/user/.local/share/sheba/bin"

[hosts.pi]
binary = "/home/user/.local/bin/pi"
agent_dir = "/home/user/.pi/agent"
offline = true

[hosts.codex]
binary = "/home/user/.local/bin/codex"
codex_home = "/home/user/.codex"

[providers.corp]
protocol = "openai-compatible"
auth_kind = "api-key"
base_url = "https://corp-gateway.example.invalid/v1"
allowed_origins = ["https://corp-gateway.example.invalid"]
env_var = "CORP_API_KEY"
# Omitting visibility defaults to "granted-projects" (fail closed)

[models.corp-fast]
template = "fast_v2"
provider = "corp"

[profiles.corp]
host = "pi"
shim_name = "pi-corp"
default_model = "corp-fast"
arg_precedence = "caller-wins"

[grants."0123456789abcdef0123456789abcdef"]
common_dir_realpath = "/home/user/repos/my-repo/.git"
common_dir_dev = 2049
common_dir_ino = 12345678
granted_at = "2026-12-01T12:00:00Z"
scopes = ["*"]

[clone_overrides."0123456789abcdef0123456789abcdef"]
default_model = "corp-fast"
```

**Validation Rules**:
- Any `api_key`, `token`, or inline secret field in `host.toml` MUST be rejected (`exit 2`).
- `providers.<id>.visibility` omitted in `host.toml` MUST default to `"granted-projects"`.
- If `allowed_origins` is non-empty, `base_url` normalized origin MUST match an entry (`exit 2`).

---

## 3. Layer 3 — Project Config (`<worktree>/sheba.toml`)

Git-tracked, **untrusted input**.

```toml
schema_version = 1
default_host = "pi"
default_model = "fast-v2"

[hosts.pi]
default_model = "fast-v2"
plugins_enable = ["pi-codemode"]
plugins_disable = []

[hosts.codex]
default_model = "fast-v2"
plugins_enable = []
plugins_disable = []
```

**Validation Rules**:
- Strictly closed schema: any `base_url`, `env_var`, `api_key`, `binary`, `command`, `grants`, `allowed_origins`, `providers`, `export`, or unknown key MUST fail closed with `exit 2`.
- All referenced models, profiles, and plugins are logical IDs validated through Phase 2 Final-State Authorization Gate.

---

## 4. State Artifacts (`$XDG_STATE_HOME/sheba`, `0700`)

- **`v1/shims.json`** (`0600`):
  ```json
  {
    "schema_version": 1,
    "bin_dir": "/home/user/.local/share/sheba/bin",
    "shims": {
      "sheba-pi": {
        "name": "sheba-pi",
        "host": "pi",
        "profile": null,
        "sha256": "<64-hex>",
        "sheba_bin": "/home/user/.local/bin/sheba"
      }
    }
  }
  ```
- **`v1/ledger.json`** (`0600`): Stores `schema_version: 1`, `targets` map keyed by `(worktree_root, git_dir, relative_path)` containing `(target_dev, target_ino)`, per-JSON-Pointer `FieldBaseline` (`value_type`, `sha256`), and optional `PendingIntent` (`txid`, `parent_dev`, `parent_ino`, `pre_exists`, `pre_dev`, `pre_ino`, `pre_digest`, `expected_digest`, `staged_dev`, `staged_ino`, `temp_name`, `next_fields`). Never stores raw mixed file bodies or plaintext secrets.
