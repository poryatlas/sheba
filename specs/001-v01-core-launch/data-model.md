# Data Model: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **Schemas**: [config-schema.md](contracts/config-schema.md)

Every constrained field below is the canonical definition cited by `tasks.md`.

## 1. Core Enumerations & Status Vocabularies

- **`ExitCode`** (int enum): `SUCCESS = 0`, `CI_POLICY_FAILURE = 1` (reserved), `INVALID_INPUT_OR_SECURITY = 2`, `MISSING_BINDING = 3`, `CONFLICT_OR_DENIED = 4`, `HOST_UNAVAILABLE = 5`, `IO_OR_CORRUPT_STATE = 6`.
- **`Visibility`** (str enum): `"public"` | `"granted-projects"` | `"project-opt-in"`.
- **`SourceLayer`** (str enum): `"global"` | `"machine"` | `"project"` | `"machine_clone"` | `"profile"` | `"cli"`.
- **`HostId`** (str enum, `v0.1` active subset): `"pi"` | `"codex"` (reserved names for collision checks also cover `"dsh"`, `"agy"`).
- **`ExecutionStatus`** (str enum, test run record): `"PASS"` | `"FAIL"` | `"BLOCKED"` | `"NOT RUN"`.
- **`CapabilityState`** (str enum, capability ledger): `"passed"` | `"failed"` | `"unmet"` | `"unverified"`.
- **`ArgPrecedence`** (str enum): `"caller-wins"` (default) | `"profile-wins"`.
- **`TargetPurpose`** (str enum): `"sheba_owned"` | `"shared_host_config"` | `"git_tracked"`.
- **`JsonValueType`** (str enum): `"string"` | `"number"` | `"boolean"` | `"null"` | `"array"` | `"object"`.
- **`FieldDecisionState`** (11-state str enum): `"ignore"` | `"unmanaged"` | `"create"` | `"needs_claim_matched"` | `"needs_claim_differs"` | `"noop"` | `"update"` | `"drifted"` | `"converged_unrecorded"` | `"conflict"` | `"orphaned"`.

---

## 2. Configuration & Authorization Entities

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
- `ProviderRoute.base_url`: `str | None`, optional; **forbidden in `<worktree>/sheba.toml`**; if present must be valid `http://` or `https://` URL with no embedded `user:pass@`, query, fragment, or control chars.
- `ProviderRoute.allowed_origins`: `tuple[str, ...]`, optional (Machine-Local only); each item normalized `<scheme>://<host>[:<port>]`; if non-empty, `base_url` origin MUST belong to `allowed_origins` (`exit 2` on mismatch).
- `ProviderRoute.env_var`: `str | None`, optional (Machine-Local only; **forbidden in `<worktree>/sheba.toml`**); if present must match `^[A-Z_][A-Z0-9_]{0,127}$`, MUST NOT collide with reserved runtime/host/T3 control env vars (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL`, `SHEBA_SHIM_DEPTH`, `PI_OFFLINE`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`, `T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, or any `XDG_*` / `SHEBA_*` prefix; `exit 2`), and plaintext secret patterns are rejected (`exit 2`).
- `ProviderRoute.visibility`: `Visibility`, defaults to `"granted-projects"` when omitted in `host.toml`, or `"public"` for non-private global catalog entries.
- `ProviderRoute.hosts`: `tuple[HostId, ...]`, optional, non-empty when set (omitted = all `v0.1` hosts).

### `PiModelNativeCompat` & `CodexModelNativeCompat` (Adapter-Closed Compatibility Maps)
Strict closed schemas replacing unconstrained `Any`:
- `PiModelNativeCompat.disabled_thinking_levels`: `tuple[str, ...]`, optional, subset of `{"off", "minimal", "low", "medium", "high", "xhigh", "max"}`.
- `PiModelNativeCompat.thinking_level_map`: `dict[str, str]`, optional, keys & values in allowed thinking levels.
- `PiModelNativeCompat.max_tokens_field`: `str | None`, optional, enum `{"max_tokens", "max_completion_tokens"}`.
- `CodexModelNativeCompat.reasoning_effort`: `str | None`, optional, enum `{"low", "medium", "high", "xhigh", "max"}`.
- `CodexModelNativeCompat.native_profile`: `str | None`, optional, regex `^[a-z0-9][a-z0-9_-]{0,63}$` (Sheba binding constraint: a dot-free lowercase subset of Codex V2 plain profile names; native Codex CLI `--profile` also accepts uppercase, leading `_`, and longer plain names).

### `ModelBinding` (Global or Machine-Local Layer)
Connects a logical model ID to a `ModelTemplate`, `ProviderRoute`, and closed per-host native compat tables (matching TOML `[models.<id>.native.<host>]`).
- `ModelBinding.id`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ModelBinding.template`: `str | None`, optional reference to `ModelTemplate.id` (either `template` or explicit `remote_id` required).
- `ModelBinding.remote_id`: `str | None`, optional override string when `template` is omitted.
- `ModelBinding.provider`: `str`, required reference to `ProviderRoute.id` (missing -> `exit 3`).
- `ModelBinding.visibility`: `Visibility`, defaults to `"granted-projects"` in `host.toml`, `"public"` in `global/config.toml`; transitive authorization is evaluated **conjunctively per item** across `ModelBinding`, its referenced `ProviderRoute`, active `HostInstance`, and enabled `PluginDeclaration`s: explicitly selecting a `ModelBinding` (or `ProfileConfig`) inside `<worktree>/sheba.toml`, `clone_overrides`, or active `ProfileConfig` opts in to that `ModelBinding` and its transitively required `project-opt-in` `ProviderRoute` / `HostInstance` (whereas bare CLI `--model`/`-m` alone NEVER satisfies `project-opt-in` -> `exit 4`, and `project-opt-in` `PluginDeclaration`s always require explicit `plugins_enable`); every `granted-projects` item in the closure independently requires a verified `CloneGrant` covering `"*"` or its exact typed scope.
- `ModelBinding.hosts`: `tuple[HostId, ...]`, optional, intersected with `ProviderRoute.hosts`.
- `ModelBinding.native`: `dict[HostId, PiModelNativeCompat | CodexModelNativeCompat]`, optional closed per-host compatibility specs.

### `PluginDeclaration` (Global or Machine-Local Layer)
Named host plugin/extension toggleable at launch time.
- `PluginDeclaration.id`: `str`, required, regex `^[a-z0-9][a-z0-9._:-]{0,63}$`.
- `PluginDeclaration.host`: `HostId`, required.
- `PluginDeclaration.native_ref`: `str`, required (**forbidden in `<worktree>/sheba.toml`**; for Pi: validated local extension path or verified identifier; for Codex: `"<plugin-id>@<marketplace>"` matching `[plugins."id@marketplace"].enabled`).
- `PluginDeclaration.visibility`: `Visibility`, defaults to `"granted-projects"` in `host.toml`, `"public"` in `global/config.toml`.
- `PluginDeclaration.enabled_by_default`: `bool`, default `False`.

### `McpEnvBinding` (Machine-Local Layer — Minimal `v0.1` Env-Scrub Metadata)
Declares machine-private MCP credential environment variable names so `_launch` scrubs unauthorized MCP `env_var`s in `v0.1` (full MCP resource projection stays in `v0.2`).
- `McpEnvBinding.id`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `McpEnvBinding.env_var`: `str`, required, regex `^[A-Z_][A-Z0-9_]{0,127}$`, MUST NOT collide with reserved runtime/host/T3 control env vars (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL`, `SHEBA_SHIM_DEPTH`, `PI_OFFLINE`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`, `T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, or any `XDG_*` / `SHEBA_*` prefix; `exit 2`).
- `McpEnvBinding.visibility`: `Visibility`, defaults to `"granted-projects"`.
- `McpEnvBinding.hosts`: `tuple[HostId, ...]`, optional.
- **Duplicate `env_var` & Non-Public Scrub Rule**: If any **unauthorized** non-`public` (`granted-projects` OR not-enabled `project-opt-in`) `ProviderRoute` OR `McpEnvBinding` references `env_var` `X`, `X` MUST be added to `EffectiveResolution.env_vars_to_scrub` and stripped from the child environment even if another binding also names `X`; on any Sheba-spawned reused daemon, **ALL** non-`public` (`granted-projects` AND `project-opt-in`) Sheba-declared `ProviderRoute.env_var` and `McpEnvBinding.env_var` names are added to `env_vars_to_scrub`. If the selected provider requires `X` (`auth_kind == "api-key"`), post-scrub verification MUST fail closed with `exit 3` before `os.execve`.

### `HostInstance` (Machine-Local Layer)
Named host root declared under `[hosts.pi.instances.<id>]` or `[hosts.codex.instances.<id>]`, plus the dedicated public Codex discovery root `[hosts.codex.public]` (whose closed TOML key `codex_home` maps to `HostInstance(id="public", host="codex", root_dir=codex_home, visibility="public")`).
- `HostInstance.id`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`; on host `codex`, `"public"` is reserved exclusively for `[hosts.codex.public]` (declaring `[hosts.codex.instances.public]` fails closed with `exit 2`).
- `HostInstance.host`: `HostId`, required.
- `HostInstance.root_dir`: `str`, required canonical absolute path (no `..`, no `$VAR`/backticks; `PI_CODING_AGENT_DIR` for Pi or `CODEX_HOME` for Codex; mapped from `codex_home` on `[hosts.codex.public]`).
- `HostInstance.visibility`: `Visibility`, defaults to `"granted-projects"` (fixed to `"public"` for `[hosts.codex.public]`).

### `ProfileConfig` (Global or Machine-Local Layer)
Named configuration preset exportable as a T3 Code launcher shim.
- `ProfileConfig.name`: `str`, required, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ProfileConfig.host`: `HostId`, required.
- `ProfileConfig.shim_name`: `str`, optional (defaults to `f"{host}-{name}"`), regex `^[a-z0-9][a-z0-9._-]{0,63}$`, MUST NOT collide with reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) or any other profile's `shim_name` (`exit 2`).
- `ProfileConfig.default_model`: `str | None`, optional reference to `ModelBinding.id`.
- `ProfileConfig.plugins_enable`: `tuple[str, ...]`, optional list of `PluginDeclaration.id` (disjoint from `plugins_disable` within same layer -> `exit 2`).
- `ProfileConfig.plugins_disable`: `tuple[str, ...]`, optional list of `PluginDeclaration.id`.
- `ProfileConfig.arg_precedence`: `ArgPrecedence`, default `"caller-wins"`.
- `ProfileConfig.instance_id`: `str | None`, optional reference to `HostInstance.id` (missing -> `exit 3`).
- **Non-Public Profile Rule**: A profile is treated as private (`granted-projects`) whenever its resolved `ModelBinding`, `ProviderRoute`, `HostInstance`, or any enabled `PluginDeclaration` has visibility `"granted-projects"`. On any Sheba-spawned reused daemon without per-thread workspace authorization, **every** final effective `ModelBinding`, `ProviderRoute`, `HostInstance`, and enabled `PluginDeclaration` MUST have `visibility == "public"` (rejecting both `"granted-projects"` AND `"project-opt-in"` items with `exit 4`).

### `ProjectHostSelection` & `ProjectConfig` (`<worktree>/sheba.toml` — Untrusted Input)
Strictly closed schema; any unknown key or privileged field (`base_url`, `env_var`, `api_key`, `binary`, `command`, `grants`, `allowed_origins`, `providers`, `mcp_env`, `export`) fails closed with `exit 2`.
- `ProjectHostSelection.default_model`: `str | None`, optional logical `ModelBinding.id`.
- `ProjectHostSelection.profile`: `str | None`, optional logical `ProfileConfig.name`.
- `ProjectHostSelection.plugins_enable`: `tuple[str, ...]`, optional logical `PluginDeclaration.id` list (disjoint from `plugins_disable` -> `exit 2`).
- `ProjectHostSelection.plugins_disable`: `tuple[str, ...]`, optional logical `PluginDeclaration.id` list.
- `ProjectConfig.schema_version`: `int`, required, must equal `1`.
- `ProjectConfig.default_host`: `HostId | None`, optional.
- `ProjectConfig.default_profile`: `str | None`, optional logical `ProfileConfig.name`.
- `ProjectConfig.default_model`: `str | None`, optional logical `ModelBinding.id`.
- `ProjectConfig.hosts`: `dict[HostId, ProjectHostSelection]`, optional.

### `CloneOverride` (`host.toml` `[clone_overrides.<clone_id>]`)
Machine-local private per-clone preference override winning over `<worktree>/sheba.toml`.
- `CloneOverride.clone_id`: `str`, required, 32 lowercase hex chars (`^[0-9a-f]{32}$`).
- `CloneOverride.default_model`: `str | None`, optional logical `ModelBinding.id`.
- `CloneOverride.profile`: `str | None`, optional logical `ProfileConfig.name`.
- `CloneOverride.plugins_enable`: `tuple[str, ...]`, optional (disjoint from `plugins_disable` -> `exit 2`).
- `CloneOverride.plugins_disable`: `tuple[str, ...]`, optional.

### `CloneGrant` (`host.toml` `[grants.<clone_id>]`), `CloneIdentityRecord` (`host.toml` `[clone_identities.<clone_id>]`) & `WorktreeIdentity` (Runtime Derived)
- `CloneGrant.clone_id`: `str`, required, regex `^[0-9a-f]{32}$`.
- `CloneGrant.common_dir_realpath`: `str`, required canonical absolute path to Git `common-dir`.
- `CloneGrant.common_dir_dev`: `int`, required `st_dev`.
- `CloneGrant.common_dir_ino`: `int`, required `st_ino`.
- `CloneGrant.granted_at`: `str`, required ISO-8601 UTC timestamp.
- `CloneGrant.scopes`: `tuple[str, ...]`, required non-empty list of `"*"` or exact typed scopes: `provider:<id>`, `model:<id>`, `plugin:<id>`, `instance:<id>`, `mcp_env:<id>` (each `granted-projects` item in the dependency closure requires `"*"` or its exact typed scope; any `granted-projects` `McpEnvBinding` not covered by `"*"` or `mcp_env:<id>` has its `env_var` scrubbed).
- `CloneIdentityRecord.clone_id`: `str`, required, regex `^[0-9a-f]{32}$` (non-authorizing identity binding retained across `grant --revoke` so a `cp -a` copy can never reuse a revoked clone's `clone_id` or hijack its `clone_overrides`).
- `CloneIdentityRecord.common_dir_realpath`: `str`, required canonical absolute path to Git `common-dir`.
- `CloneIdentityRecord.common_dir_dev`: `int`, required `st_dev`.
- `CloneIdentityRecord.common_dir_ino`: `int`, required `st_ino`.
- `WorktreeIdentity.worktree_root`: `str`, canonical absolute path.
- `WorktreeIdentity.is_linked_worktree`: `bool`.
- `WorktreeIdentity.common_dir_realpath`: `str`.
- `WorktreeIdentity.common_dir_dev`: `int`.
- `WorktreeIdentity.common_dir_ino`: `int`.
- `WorktreeIdentity.reverse_gitdir_valid`: `bool` (MUST be `True` for grant admission and `sheba grant`).

---

## 3. Resolution, Adapter Capability & Diagnostic Entities

### `ProvenanceField` & `EffectiveResolution`
- `ProvenanceField.value`: `str | bool | tuple[str, ...] | None`.
- `ProvenanceField.source_layer`: `SourceLayer`.
- `ProvenanceField.source_label`: `str` (redacted for `host.toml`, never exposing raw private URLs/secrets).
- `EffectiveResolution.effective_cwd`: `str` (final host `cwd` after parsing `--cwd`/`-C`/`--cd`).
- `EffectiveResolution.host`: `HostId`.
- `EffectiveResolution.subcommand`: `str | None` (e.g., `"app-server"`, `"daemon"`, `"remote-control"`, `"exec-server"`, `"exec"`, `"review"`, `None`).
- `EffectiveResolution.provider`: `ProviderRoute | None`.
- `EffectiveResolution.model`: `ModelBinding | None`.
- `EffectiveResolution.instance`: `HostInstance | None`.
- `EffectiveResolution.plugins_enabled`: `tuple[PluginDeclaration, ...]`.
- `EffectiveResolution.plugins_disabled`: `tuple[PluginDeclaration, ...]`.
- `EffectiveResolution.provenance`: `dict[str, ProvenanceField]` keyed by resolved field name (`"host"`, `"profile"`, `"model"`, `"provider"`, `"instance"`, `"plugin:<id>"`).
- `EffectiveResolution.env_vars_to_scrub`: `frozenset[str]` (all unauthorized non-`public` `host.toml` provider + MCP `env_var`s on single-session launches; ALL non-`public` — both `granted-projects` AND `project-opt-in` — Sheba-declared provider + MCP `env_var`s on `public`-only Sheba-spawned reused daemons, preserving unrelated T3 session vars).
- `EffectiveResolution.authorization_verdict`: `"allowed"` | `"denied"`.
- `EffectiveResolution.denial_reason`: `str | None`.
- `EffectiveResolution.recovery_hint`: `str | None`.

### `WriteTargetAdmission` & `HostAdapterCapability`
- `WriteTargetAdmission.target_relpath`: `str` (e.g., `".pi/settings.json"`).
- `WriteTargetAdmission.purpose`: `TargetPurpose`.
- `WriteTargetAdmission.version_write_window_state`: `CapabilityState`.
- `WriteTargetAdmission.real_state_changing_write_state`: `CapabilityState`.
- `WriteTargetAdmission.admitted`: `bool` (`True` ONLY when BOTH states above are `"passed"`).
- `HostAdapterCapability.host`: `HostId`.
- `HostAdapterCapability.pinned_version`: `str | None`.
- `HostAdapterCapability.subcommand_matrix`: `dict[str, str]` (exact full subcommand path -> `"standalone_verified"` | `"requires_no_daemon"` | `"spawned_reused_daemon"` | `"fail_closed_unverified"` | `"probe"`; any `"fail_closed_unverified"` entry, `--remote`/`--code-mode-host`/`--worktree`, or unclassified subcommand fails closed with `exit 4` before `os.execve` for default, public, AND private launches).
- `HostAdapterCapability.launch_projection_state`: `CapabilityState`.
- `HostAdapterCapability.plugin_toggle_state`: `CapabilityState`.
- `HostAdapterCapability.config_observe_state`: `CapabilityState` (tracked independently of launch projection so "launch verified, config observation unverified" stays distinguishable).
- `HostAdapterCapability.write_targets`: `dict[str, WriteTargetAdmission]` keyed by `target_relpath`.

---

## 4. State Artifacts (`v1/shims.json` & `v1/ledger.json`)

### `ShimRecord` & `ShimManifest` (`$XDG_STATE_HOME/sheba/v1/shims.json`, `0600`)
- `ShimManifest.schema_version`: `int`, must equal `1`.
- `ShimManifest.directories`: `dict[str, dict[str, ShimRecord]]`, keyed by canonical `bin_dir` path -> `ShimRecord.name` (supports multiple `--bin-dir` targets cleanly without cross-dir mis-pruning).
- `ShimRecord.name`: `str`, regex `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `ShimRecord.host`: `HostId`.
- `ShimRecord.profile`: `str | None`.
- `ShimRecord.sha256`: `str`, regex `^[0-9a-f]{64}$` of exact generated shim bytes.
- `ShimRecord.sheba_bin`: `str`, absolute path quoted via `shlex.quote` inside `exec`.

### `FieldBaseline`, `LedgerTarget` & `PendingIntent` (`$XDG_STATE_HOME/sheba/v1/ledger.json`, `0600`)
- `FieldBaseline.pointer`: `str`, valid RFC 6901 JSON Pointer (`~` -> `~0`, `/` -> `~1`, starting with `/`).
- `FieldBaseline.value_type`: `JsonValueType` (explicitly distinguishes JSON `"null"` from missing pointer).
- `FieldBaseline.normalized_sha256`: `str`, regex `^[0-9a-f]{64}$` of `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")` (distinct from whole-file raw-byte SHA-256).
- `LedgerTarget.target_key`: `str`, regex `^[0-9a-f]{64}$` equal to `sha256(json.dumps([worktree_root, git_dir, relative_path], separators=(",", ":")))` (unambiguous JSON object key).
- `LedgerTarget.worktree_root`: `str`, canonical absolute path.
- `LedgerTarget.git_dir`: `str`, canonical absolute path.
- `LedgerTarget.relative_path`: `str`, safe relative path inside `worktree_root`.
- `LedgerTarget.target_dev`: `int | None`.
- `LedgerTarget.target_ino`: `int | None`.
- `LedgerTarget.fields`: `dict[str, FieldBaseline]` keyed by `FieldBaseline.pointer`.
- `LedgerTarget.pending`: `PendingIntent | None`.
- `PendingIntent.txid`: `str`, regex `^[0-9a-f]{16}$`.
- `PendingIntent.parent_dev`: `int`.
- `PendingIntent.parent_ino`: `int`.
- `PendingIntent.pre_exists`: `bool`.
- `PendingIntent.pre_dev`: `int | None` (MUST be `None` iff `pre_exists is False`; non-null `int` iff `pre_exists is True`).
- `PendingIntent.pre_ino`: `int | None` (same nullability invariant as `pre_dev`).
- `PendingIntent.pre_digest`: `str | None` (whole-file raw-byte SHA-256 `^[0-9a-f]{64}$` iff `pre_exists is True`, else `None`).
- `PendingIntent.expected_digest`: `str`, whole-file raw-byte SHA-256 `^[0-9a-f]{64}$` of staged file.
- `PendingIntent.staged_dev`: `int`.
- `PendingIntent.staged_ino`: `int`.
- `PendingIntent.temp_name`: `str`, MUST equal `f".sheba-tmp-{target_key[:8]}-{txid}"`.
- `PendingIntent.next_fields`: `dict[str, FieldBaseline]`.

---

## 5. Key State Transitions

1. **Grant Lifecycle**: `UNGRANTED` --(`grant`, default `scopes = ["*"]` when `--scope` omitted; safe retry if interrupted after writing `<common-dir>/sheba-clone-id` when `host.toml` has no matching `[clone_identities]`/`[grants]`/`[clone_overrides]`)--> records non-authorizing `CloneIdentityRecord` + active `CloneGrant` (`GRANTED`); `GRANTED` --(repeat `grant` on same verified clone)--> if normalized `scopes` identical -> `unchanged` (preserves `granted_at`, zero `host.toml` writes), else `updated` (atomically replaces `scopes` & updates `granted_at`); `GRANTED` --(`grant --revoke`)--> removes `CloneGrant` while retaining `CloneIdentityRecord`, `<common-dir>/sheba-clone-id`, and any `[clone_overrides]` (`UNGRANTED`; repeat `--revoke` -> `exit 0` idempotent) --(re-`grant` on same original clone matching `CloneIdentityRecord`)--> `GRANTED` (reuses original `clone_id`); `GRANTED` or `REVOKED` --(`cp -a` main clone)--> `DENIED (exit 4)` --(explicit `grant` on copy, whose `clone_id` mismatches `CloneIdentityRecord`/`CloneGrant` or has orphan `clone_overrides`)--> allocates new `clone_id` + new `CloneIdentityRecord` keeping original `clone_id`, `CloneIdentityRecord`, `CloneGrant`, & `clone_overrides` intact (whereas `grant --revoke` on copy exits `4` preserving original state); `GRANTED` --(`cp -a` linked worktree)--> `DENIED (exit 4)` (requires valid Git worktree registration first).
2. **Shim Lifecycle**: `ABSENT` --(`export-bin`)--> `CURRENT` --(config/binary changes)--> `STALE` --(`export-bin` refresh)--> `CURRENT`; `CURRENT` --(marker missing or SHA-256 mismatch)--> `CONFLICT (exit 4, preserved untouched)`.
3. **Managed Native-File Lifecycle** (strictly gated by `WriteTargetAdmission.admitted == True` AND pre-diff credential-ref guard AND non-private target fence for shared/Git files):
   - `UNOWNED + Exists` --(`claim`)--> `OWNED (B=C)`
   - `OWNED` --(`sync` on non-private `D`, `C==B`, `D!=B`)--> `PENDING` --(`os.replace` + ledger commit)--> `OWNED (B=D)`
   - `OWNED` --(`sync` with `granted-projects` `D` on `shared_host_config` or `git_tracked`)--> `BLOCKED (exit 4, disk & B preserved)`
   - **4 Crash Boundaries**:
     - Boundary 1 (pre-`pending`): `recover` -> `exit 0` no-op (old target & old `B` preserved).
     - Boundary 2 (staged + `pending`, pre-replace): `claim`/`release` -> `exit 4`; `recover` Rule 1 -> clean temp matching `staged_identity`, keep old `B`, clear `pending` (`exit 0`).
     - Boundary 3 (post-replace, pre-commit): `claim`/`release` -> `exit 4`; `recover` Rule 2 -> advance `B`, update identity, clear `pending` (`exit 0`); Rule 3 conflict -> preserve disk, old `B`, **and `pending`** (`exit 4`).
     - Boundary 4 (post-commit, `pending` cleared): `recover` -> `exit 0` no-op (committed target & new `B` preserved).
