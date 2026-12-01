# Data Model: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **Schemas**: [config-schema.md](contracts/config-schema.md)

Every constrained field below is the canonical definition cited by [tasks.md](tasks.md).

## 1. Core Enumerations & Status Vocabularies

- **`ExitCode`** (int enum): `SUCCESS = 0`, `CI_POLICY_FAILURE = 1` (reserved), `INVALID_INPUT_OR_SECURITY = 2`, `MISSING_BINDING = 3`, `CONFLICT_OR_DENIED = 4`, `HOST_UNAVAILABLE = 5`, `IO_OR_CORRUPT_STATE = 6`.
- **`Visibility`** (str enum): `"public"` | `"granted-projects"` | `"project-opt-in"`.
- **`SourceLayer`** (str enum): `"global"` | `"machine"` | `"project"` | `"machine_clone"` | `"profile"` | `"cli"`.
- **`HostId`** (str enum, `v0.1` active subset): `"pi"` | `"codex"` (reserved future values: `"dsh"`, `"agy"`).
- **`ExecutionStatus`** (str enum, test run record): `"PASS"` | `"FAIL"` | `"BLOCKED"` | `"NOT RUN"`.
- **`CapabilityState`** (str enum, capability ledger): `"passed"` | `"failed"` | `"unmet"` | `"unverified"`.
- **`ArgPrecedence`** (str enum): `"caller-wins"` (default) | `"profile-wins"`.
- **`FieldDecisionState`** (11-state str enum): `"ignore"` | `"unmanaged"` | `"create"` | `"needs_claim_matched"` | `"needs_claim_differs"` | `"noop"` | `"update"` | `"drifted"` | `"converged_unrecorded"` | `"conflict"` | `"orphaned"`.

---

## 2. Entities & Constrained Fields

### `ModelTemplate` (Global Layer)
Portable model capability specification independent of provider URLs or credentials.
- `ModelTemplate.id`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ModelTemplate.remote_id`: `str`, required, non-empty, no control characters.
- `ModelTemplate.context_window`: `int | None`, optional, if present `>= 1024`.
- `ModelTemplate.max_output_tokens`: `int | None`, optional, if present `>= 1` and `<= context_window` when both set.
- `ModelTemplate.reasoning_efforts`: `tuple[str, ...]`, optional, subset of `{"minimal", "low", "medium", "high", "xhigh", "max"}`.

### `ProviderRoute` (Global or Machine-Local Layer)
Protocol routing and authorization binding for a model provider.
- `ProviderRoute.id`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ProviderRoute.protocol`: `str`, required, enum `{"openai-compatible", "anthropic-messages", "native-oauth", "codex-native"}`.
- `ProviderRoute.auth_kind`: `str`, required, enum `{"api-key", "oauth", "none"}`.
- `ProviderRoute.base_url`: `str | None`, optional; **forbidden in `<worktree>/sheba.toml`**; if present must be valid `http://` or `https://` URL with no embedded username/password (`user:pass@`), query, fragment, or control chars.
- `ProviderRoute.allowed_origins`: `tuple[str, ...]`, optional (Machine-Local only); each item must be normalized `<scheme>://<host>[:<port>]`; if non-empty, `base_url` origin MUST belong to `allowed_origins` (`exit 2` on mismatch).
- `ProviderRoute.env_var`: `str | None`, optional (Machine-Local only; **forbidden in `<worktree>/sheba.toml`**); if present must match `^[A-Z_][A-Z0-9_]{0,127}$`; plaintext secret patterns rejected (`exit 2`).
- `ProviderRoute.visibility`: `Visibility`, defaults to `"granted-projects"` when omitted on any machine-private provider (`host.toml`), or `"public"` for non-private global catalog entries.
- `ProviderRoute.hosts`: `tuple[HostId, ...]`, optional, non-empty when set (omitted = all supported hosts).

### `ModelBinding` (Global or Machine-Local Layer)
Connects a logical model ID to a `ModelTemplate`, `ProviderRoute`, and optional per-host compatibility settings.
- `ModelBinding.id`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ModelBinding.template`: `str | None`, optional reference to `ModelTemplate.id` (either `template` or explicit `remote_id` required).
- `ModelBinding.remote_id`: `str | None`, optional override string when `template` is omitted.
- `ModelBinding.provider`: `str`, required reference to `ProviderRoute.id`.
- `ModelBinding.native_compat`: `dict[HostId, dict[str, Any]]`, optional per-host adapter compatibility metadata (e.g., Pi `thinkingLevelMap`, `disabled_thinking_levels`, `compat`).

### `PluginDeclaration` (Global or Machine-Local Layer)
Named host plugin/extension toggleable at launch time (and in project declarations by ID only).
- `PluginDeclaration.id`: `str`, required, regex `^[a-z0-9][a-z0-9._:-]{0,63}$`.
- `PluginDeclaration.host`: `HostId`, required.
- `PluginDeclaration.native_ref`: `str`, required (host-native flag/extension/feature identifier; **forbidden in `<worktree>/sheba.toml`**).
- `PluginDeclaration.visibility`: `Visibility`, defaults to `"granted-projects"` when declared in `host.toml`, `"public"` when declared in `global/config.toml`.
- `PluginDeclaration.enabled_by_default`: `bool`, default `False`.

### `ProfileConfig` (Global or Machine-Local Layer)
Named configuration preset exportable as a T3 Code launcher shim.
- `ProfileConfig.name`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ProfileConfig.host`: `HostId`, required.
- `ProfileConfig.shim_name`: `str`, optional (defaults to `f"{host}-{name}"`), regex `^[a-z0-9][a-z0-9._-]{0,63}$`, MUST NOT collide with reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) or another profile's `shim_name` (`exit 2`).
- `ProfileConfig.default_model`: `str | None`, optional reference to `ModelBinding.id`.
- `ProfileConfig.plugins_enable`: `tuple[str, ...]`, optional list of `PluginDeclaration.id`.
- `ProfileConfig.plugins_disable`: `tuple[str, ...]`, optional list of `PluginDeclaration.id`.
- `ProfileConfig.arg_precedence`: `ArgPrecedence`, default `"caller-wins"`.
- `ProfileConfig.instance_id`: `str | None`, optional reference to a host instance root declared in `host.toml`.

### `ProjectConfig` (`<worktree>/sheba.toml` — Untrusted Input)
Strictly closed schema; any unknown key or privileged field (`base_url`, `env_var`, `api_key`, `binary`, `command`, `grants`, `allowed_origins`) fails closed with `exit 2`.
- `ProjectConfig.schema_version`: `int`, required, must equal `1`.
- `ProjectConfig.default_host`: `HostId | None`, optional.
- `ProjectConfig.default_profile`: `str | None`, optional logical `ProfileConfig.name`.
- `ProjectConfig.default_model`: `str | None`, optional logical `ModelBinding.id`.
- `ProjectConfig.hosts`: `dict[HostId, ProjectHostSelection]`, optional per-host overrides (`default_model`, `profile`, `plugins_enable`, `plugins_disable` — logical IDs only).

### `CloneGrant` (`host.toml` `[grants.<clone_id>]`)
Copy-safe machine-local authorization binding a repository clone to private visibility scopes.
- `CloneGrant.clone_id`: `str`, required, 32 lowercase hex chars (`^[0-9a-f]{32}$`), stored in `<common-dir>/sheba-clone-id`.
- `CloneGrant.common_dir_realpath`: `str`, required, canonical absolute path to Git `common-dir` (no `..`, no control chars).
- `CloneGrant.common_dir_dev`: `int`, required, `st_dev` of verified `common-dir`.
- `CloneGrant.common_dir_ino`: `int`, required, `st_ino` of verified `common-dir`.
- `CloneGrant.granted_at`: `str`, required, ISO-8601 UTC timestamp.
- `CloneGrant.scopes`: `tuple[str, ...]`, required non-empty list (`"*"` for all machine-private bindings, or specific `provider:<id>` / `plugin:<id>` entries).

### `WorktreeIdentity` (Runtime Derived)
- `WorktreeIdentity.worktree_root`: `str`, canonical absolute path.
- `WorktreeIdentity.is_linked_worktree`: `bool`.
- `WorktreeIdentity.common_dir_realpath`: `str`.
- `WorktreeIdentity.common_dir_dev`: `int`.
- `WorktreeIdentity.common_dir_ino`: `int`.
- `WorktreeIdentity.reverse_gitdir_valid`: `bool` — MUST be `True` for grant admission (`False` when a copied linked worktree's `<common-dir>/worktrees/<name>/gitdir` does not canonically point back to `<worktree>/.git`).

### `EffectiveResolution` & `ProvenanceField` (Two-Phase Output)
- `ProvenanceField.value`: `Any`.
- `ProvenanceField.source_layer`: `SourceLayer`.
- `ProvenanceField.source_label`: `str` (redacted label for `host.toml`, never exposing private URLs/secrets).
- `EffectiveResolution.effective_cwd`: `str` (final host `cwd` accounting for explicit `--cwd`/`-C`/`--cd`).
- `EffectiveResolution.host`: `HostId`.
- `EffectiveResolution.subcommand`: `str | None` (e.g., `"app-server"`, `"exec"`, `None`).
- `EffectiveResolution.provider`: `ProviderRoute | None`.
- `EffectiveResolution.model`: `ModelBinding | None`.
- `EffectiveResolution.plugins_enabled`: `tuple[PluginDeclaration, ...]`.
- `EffectiveResolution.plugins_disabled`: `tuple[PluginDeclaration, ...]`.
- `EffectiveResolution.authorization_verdict`: `"allowed"` | `"denied"`.
- `EffectiveResolution.denial_reason`: `str | None` (e.g., `"ungranted_private_provider"`, `"copied_linked_worktree"`, `"copied_main_clone"`, `"reused_daemon_private_blocked"`).
- `EffectiveResolution.recovery_hint`: `str | None` (single actionable next command/step).

### `ShimRecord` & `ShimManifest` (`$XDG_STATE_HOME/sheba/v1/shims.json`)
- `ShimManifest.schema_version`: `int`, must equal `1`.
- `ShimManifest.bin_dir`: `str`, canonical absolute path.
- `ShimManifest.shims`: `dict[str, ShimRecord]` keyed by `ShimRecord.name`.
- `ShimRecord.name`: `str`, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ShimRecord.host`: `HostId`.
- `ShimRecord.profile`: `str | None`.
- `ShimRecord.sha256`: `str`, 64 lowercase hex chars (`^[0-9a-f]{64}$`) of exact generated shim bytes.
- `ShimRecord.sheba_bin`: `str`, absolute path baked into the `exec` line.

### `LedgerTarget` & `PendingIntent` (`$XDG_STATE_HOME/sheba/v1/ledger.json`)
- `LedgerTarget.target_key`: `str`, deterministic key `(worktree_root, git_dir, relative_path)`.
- `LedgerTarget.target_dev`: `int | None` (`st_dev` at last verified state).
- `LedgerTarget.target_ino`: `int | None` (`st_ino` at last verified state).
- `LedgerTarget.fields`: `dict[str, FieldBaseline]` keyed by RFC 6901 JSON Pointer (e.g., `"/defaultProvider"`, `"/defaultModel"`), storing normalized `value_type` + `sha256` digest (never full mixed file contents).
- `LedgerTarget.pending`: `PendingIntent | None`.
- `PendingIntent.txid`: `str`, opaque unique transaction ID.
- `PendingIntent.parent_dev`: `int`, `st_dev` of parent directory.
- `PendingIntent.parent_ino`: `int`, `st_ino` of parent directory.
- `PendingIntent.pre_exists`: `bool`.
- `PendingIntent.pre_dev`: `int | None`.
- `PendingIntent.pre_ino`: `int | None`.
- `PendingIntent.pre_digest`: `str | None` (64-char hex SHA-256 of pre-write file bytes).
- `PendingIntent.expected_digest`: `str` (64-char hex SHA-256 of staged file bytes).
- `PendingIntent.staged_dev`: `int`, `st_dev` of staged temp file.
- `PendingIntent.staged_ino`: `int`, `st_ino` of staged temp file.
- `PendingIntent.temp_name`: `str`, regex `^\.sheba-tmp-[0-9a-f]{8}-[0-9a-f]{16}$`.
- `PendingIntent.next_fields`: `dict[str, FieldBaseline]`.

---

## 3. Key State Transitions

1. **Grant Lifecycle**: `UNGRANTED` --(`sheba grant` on verified worktree/clone)--> `GRANTED` --(`cp -a` clone or copied linked worktree)--> `DENIED (exit 4, identity/back-pointer mismatch)`; `GRANTED` --(`sheba grant --revoke`)--> `UNGRANTED`.
2. **Shim Lifecycle**: `ABSENT` --(`export-bin`)--> `CURRENT (digest == manifest)` --(config/sheba path changes)--> `STALE` --(`export-bin`)--> `CURRENT`; `CURRENT` --(user hand-edit or foreign replacement)--> `CONFLICT (exit 4, preserved untouched)`.
3. **Managed Native-File Field Lifecycle** (capability-gated targets only): `UNOWNED + Exists` --(`claim`)--> `OWNED (B=C)` --(`sync` with `D!=B, C==B`)--> `PENDING` --(`os.replace` + ledger commit)--> `OWNED (B=D)`; `PENDING` --(`recover` pre-match)--> `OWNED (old B)` / --(`recover` post-match)--> `OWNED (next B)` / --(`recover` mismatch)--> `PENDING (blocked exit 4)`.
