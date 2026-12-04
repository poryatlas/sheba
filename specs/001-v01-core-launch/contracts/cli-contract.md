# CLI, JSON Report & Shim Contracts (`v0.1`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **Config Schemas**: [config-schema.md](config-schema.md)

---

## 1. Semantic Exit Codes & Per-Command Matrix

| Exit Code | Meaning & Triggers |
| --- | --- |
| `0` | Success: zero-config `check`/`doctor`, read-only drift (`drifted: true`), non-destructive `init`, `grant` / idempotent `grant --revoke`, `export-bin`, `claim` / `claim --accept-current` (`C == D != B`, zero `pending`) / `release`, `sync` (`noop` — including non-TTY without `--yes` — or admitted write), `recover` (Boundaries 1/4 no-op or Rule 1/2). |
| `1` | Reserved for future `sheba check --ci` policy/drift/evidence failures. |
| `2` | Invalid CLI args, invalid `--evidence -` JSON/types/unknown keys, closed-schema/unknown key, reserved env-var collision in `ProviderRoute.env_var`/`McpEnvBinding.env_var`, reserved Codex instance ID `[hosts.codex.instances.public]`, unmanaged provider override (`--oss`/`--local-provider`), cross-layer privilege escalation, plaintext key in `host.toml`, broken explicit config path, insecure `host.toml` (`!= 0600`/wrong owner) or config dir (`!= 0700`), invalid/colliding `shim_name`, endpoint-lock violation, or shim recursion loop. |
| `3` | Missing or unresolvable required host binding, profile, model/plugin/instance ID, or required `env_var` reference (including post-scrub absence after duplicate-name stripping). |
| `4` | Visibility/grant denial (ungranted clone, copied main clone, copied linked worktree, revoked grant, bare-CLI `project-opt-in`), shim marker/SHA-256 conflict (including `--dry-run --prune`), `needs_claim`, write drift/conflict, managed-field JSON type mismatch on `claim`/`sync`, non-TTY `sync` with planned `create`/`update` writes without `--yes` (`noop` `C == B == D` exits `0` with zero writes), post-confirm/in-lock input, grant, `models.json`, or full-ledger digest change (including concurrent sibling-target or `pending` mutation during `recover`), `state.lock` contention, unresolved `pending` (including `sync`/`claim`/`release` blocked by pre-existing `pending` and `recover` Rule 3 conflict), unsafe target syntax, plaintext credential in native auth leaf (pre-diff), private `granted-projects` write onto shared/Git file, multi-instance endpoint mismatch, unverified/lost write window, non-`public` (`granted-projects` or `project-opt-in`) item on Sheba-spawned foreground `codex app-server`, or ANY launch (default, public, or private) targeting existing/managed/remote/unverified-isolation Codex backends (`app-server daemon *`, `app-server proxy`, `remote-control`, `exec-server *`, `--remote`, `--code-mode-host`, `--worktree`, unknown subcommand, or bare `codex`/`exec`/`review` lacking verified standalone isolation). |
| `5` | Missing or incompatible native host binary/version required for launch. |
| `6` | Filesystem/internal I/O failure or corrupt persisted state (`v1/ledger.json` / `v1/shims.json`). |

---

## 2. Read-Only Diagnostics & Scaffolding (`check`, `doctor`, `init`)

### `sheba check [--host pi|codex] [--profile <name>] [--model <name>] [--entry <label>] [--cwd <dir>] [--evidence -] [--json]`
- **`sheba doctor [...]`**: Exact read-model alias for `sheba check`.
- **Zero-Write Guarantee**: Performs zero disk writes, creates zero lock files, and reads host versions strictly via proven zero-write metadata methods (reporting `version: null, status: "unverified"` whenever a write-free version readout is unavailable — never invoking write-capable host `--version` paths). The `sheba` console launcher starts Python with `-B -P`, guaranteeing zero bytecode or `PYTHONPYCACHEPREFIX` cache files across all installation layouts. Direct module invocations requiring strict zero-write diagnostics MUST pass `-B` (`python -B -m sheba`) or set `PYTHONDONTWRITEBYTECODE=1`; without `-B` or `PYTHONDONTWRITEBYTECODE=1`, CPython can still emit `.pyc` files before `sheba` executes (stdlib `encodings` in C under a fresh `PYTHONPYCACHEPREFIX`, a `--system-site-packages` virtualenv's own `_virtualenv.pth` before `PYTHONUSERBASE` user-site `.pth` hooks run, or `sheba/__pycache__/__init__.cpython-*.pyc` when loaded via `PYTHONPATH` where `.pth` hooks are not processed). When the wheel is installed directly in the invoked interpreter's primary `site-packages`, the wheel's `00_sheba_no_bytecode.pth` hook additionally suppresses post-startup virtualenv and Sheba `.pyc` writes for `python -m sheba`.

**JSON Output Contract (`schema_version: 1`)**:
```json
{
  "schema_version": 1,
  "host": "pi",
  "profile": null,
  "entry": "t3:sheba-pi",
  "effective_cwd": "/abs/path/to/worktree",
  "declared": null,
  "on_disk": {
    "provider": "public_default",
    "model": "fast-v2",
    "source": ".pi/settings.json",
    "config_observe_status": "unverified",
    "baseline_status": "missing",
    "drifted": false,
    "affected_instances": ["/home/user/.pi/agent"]
  },
  "readiness": {
    "host_binary": { "status": "unverified", "version": null },
    "provider_url_missing": false,
    "env_vars": [{ "name": "CORP_API_KEY", "present": false }],
    "native_oauth": "unverified",
    "native_trust": { "verdict": "unverified", "source": null },
    "host_managed_policy": { "status": "unverified", "source": null }
  },
  "shim": { "name": "sheba-pi", "path": "/abs/path/sheba-pi", "status": "missing" },
  "runtime_observed": {
    "status": "unverified",
    "evidence_received": false,
    "session_id": null,
    "cwd": null,
    "provider": null,
    "model": null,
    "evidence_source": null,
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  },
  "blockers": [],
  "next_action": "Run `sheba init` to create a minimal public sheba.toml."
}
```
- **Closed Status Enums in `check --json`**:
  - `on_disk.config_observe_status`: `CapabilityState` (`"passed" | "failed" | "unmet" | "unverified"`, reflecting `HostAdapterCapability.config_observe_state` independently of launch state).
  - `on_disk.baseline_status`: `"missing" | "matched" | "drifted" | "pending" | "invalidated" | "unverified"` (`"unverified"` with `drifted: false` when a recorded ledger target cannot be read or parsed safely while `"pending"` retains priority and confirmed deletion remains `"drifted"`).
  - `readiness.host_binary.status`: `"available" | "missing" | "unverified"`.
  - `readiness.native_trust.verdict`: `"trusted" | "untrusted" | "unknown" | "unverified"`.
  - `readiness.host_managed_policy.status`: `"none" | "enforced" | "unverified"`.
  - `shim.status`: `"missing" | "current" | "stale" | "conflict"`.
  - `runtime_observed.status`: `CapabilityState` (`"passed" | "failed" | "unmet" | "unverified"`, per `DESIGN.md`), evaluated in strict priority order:
    1. **No evidence or mismatch**: no `--evidence -` supplied, OR `entry` / `host` / canonical `realpath(cwd)` mismatches -> `evidence_received: false`, `status: "unverified"`;
    2. **Empirical non-support (precedes null-field checks)**: matching `--evidence -` received (`evidence_received: true`) AND `capability_supported == false` -> `status: "unmet"` (even when `provider` and/or `model` are `null`), recording ONLY the closed `unmet_reason` code in `blockers` (never arbitrary raw text);
    3. **Incomplete readout**: matching `--evidence -` received (`evidence_received: true`, `capability_supported == true`) AND `provider is null` OR `model is null` (partial or dual-null readout) -> `status: "unverified"` (listing `"observed_provider"` and/or `"observed_model"` in `missing`, never falsely returning `"passed"` or `"failed"`);
    4. **Complete readout with `declared`**: matching `--evidence -` received (`evidence_received: true`, `capability_supported == true`, BOTH `provider` and `model` non-null) AND `declared` is present -> `status: "passed"` iff `(observed.provider, observed.model)` equals the effective projected native `(provider, model)` (`remote_model_id` when configured, else logical `model.id`), while `declared.model` retains the logical model ID, else `status: "failed"`;
    5. **Complete readout under zero-config**: matching `--evidence -` received (`evidence_received: true`, `capability_supported == true`, BOTH `provider` and `model` non-null) AND `declared` is `null` -> `status: "passed"`.
- When 3-layer config exists, `declared` is an object containing resolved `provider`, `model`, `visibility`, `grant`, `plugins_enabled`, `plugins_disabled`, and `provenance` (redacted source labels).
- **`--evidence -` Stdin Contract (Closed JSON Schema)**:
  - Required keys: `schema_version` (`1`), `entry` (`str`), `host` (`"pi" | "codex"`), `session_id` (`str`, non-empty), `cwd` (`str`, absolute path), `provider` (`str | null`), `model` (`str | null`).
  - Optional keys: `explicit_cli_override` (`bool`), `trust_status` (`"trusted" | "untrusted" | "unknown"`), `capability_supported` (`bool`, default `true`), `unmet_reason` (strict closed enum `"unsupported_host_flag" | "missing_plugin_api" | "missing_write_window" | "unsupported_subcommand" | "other_unmet" | null`, permitted ONLY when `capability_supported` is `false`; free-form strings, unknown codes, or providing `unmet_reason` with `capability_supported: true` MUST fail closed with `exit 2` and zero echoing of raw input text).
  - Invalid JSON, unknown keys, or wrong types MUST fail closed with redacted error (`exit 2`, never echoing raw input values).
  - Matching rule: `entry`, `host`, AND canonical `realpath(cwd)` MUST match the checked `entry`, `host`, and canonical `effective_cwd`. If ANY of `entry`, `host`, or canonical `cwd` mismatches, `runtime_observed.evidence_received` stays `false` and `runtime_observed.status` MUST remain `"unverified"` with an explicit mismatch blocker (terminal evidence NEVER upgrades an orchestrator entry, and worktree A's readout NEVER vouches for worktree B). When matched, `runtime_observed` sets `evidence_received: true`, retains the verified `session_id` and canonical `cwd`, and evaluates `status` (`"unmet"` / `"unverified"` / `"failed"` / `"passed"`) per the deterministic rules above.

### `sheba init [--cwd <dir>] [--json]`
- Creates minimal public `<worktree>/sheba.toml` (`schema_version = 1`) only when absent; preserves existing `sheba.toml` byte-for-byte (`exit 0`, returning `status: "created" | "preserved"`).

---

## 3. Authorization (`grant`, `grant --revoke`)

- **`sheba grant [--cwd <dir>] [--scope <id>...] [--json]`**:
  - Verifies Git worktree identity and reverse `gitdir` pointer (`exit 4` on copied linked worktree, reporting that valid Git worktree registration is required before `sheba grant`).
  - Normalizes requested `scopes` (sorted unique list; omitting `--scope` defaults to `scopes = ["*"]`). Valid non-wildcard scopes: `provider:<id>`, `model:<id>`, `plugin:<id>`, `instance:<id>`, `mcp_env:<id>` (invalid syntax -> `exit 2`).
  - Inside `state.lock`, resolves `clone_id` against `[clone_identities]`, `[grants]`, and `[clone_overrides]`, and mutates `0600` `host.toml` via `tomledit.py` (supporting exact table add, in-place field update, or removal) + `tomllib` semantic-diff verification + atomic `0600` replace:
    1. **Initial grant** (no `<common-dir>/sheba-clone-id`, OR **interrupted initial grant retry** where `<common-dir>/sheba-clone-id` holds a valid 32-hex ID with NO `[clone_identities."<clone_id>"]`, NO `[grants."<clone_id>"]`, and NO `[clone_overrides."<clone_id>"]` in `host.toml`): allocates a new 32-hex `clone_id` (or reuses the verified orphan `clone_id` after verifying `WorktreeIdentity`), ensures `<common-dir>/sheba-clone-id` is written, atomically creates BOTH non-authorizing `[clone_identities."<clone_id>"]` AND active `[grants."<clone_id>"]` with requested `scopes` (default `["*"]`), returns `exit 0` (`"status": "granted"`).
    2. **Re-grant after `--revoke`** (existing `<common-dir>/sheba-clone-id` has NO active `[grants."<clone_id>"]` AND its `[clone_identities."<clone_id>"]` matches current `(common_dir_realpath, common_dir_dev, common_dir_ino)`): reuses the verified original clone's `clone_id` (preserving any `[clone_overrides."<clone_id>"]`), recreates `[grants."<clone_id>"]` with requested `scopes`, returns `exit 0` (`"status": "granted"`).
    3. **Repeat `grant` on already-granted verified clone** (same `(common_dir_realpath, common_dir_dev, common_dir_ino)`): if normalized `scopes` equals existing normalized `scopes`, performs **zero writes** and preserves `granted_at` (`exit 0`, `"status": "unchanged"`); if normalized `scopes` differs, atomically **replaces** `scopes` and refreshes `granted_at` via `tomledit.py` (`exit 0`, `"status": "updated"`).
    4. **Re-grant on a `cp -a` copied main clone** (existing `<common-dir>/sheba-clone-id` is bound in `[clone_identities]` or `[grants]` to a **different** `(common_dir_realpath, common_dir_dev, common_dir_ino)`, OR has `[clone_overrides]` with no matching `[clone_identities]` record): allocates a **new 32-hex `clone_id`** for this copy, writes it to the copy's `<common-dir>/sheba-clone-id`, and creates `[clone_identities."<new_clone_id>"]` + `[grants."<new_clone_id>"]` — preserving the original clone's `clone_id`, identity record, grant, and `clone_overrides` untouched even if the original clone was previously revoked (`exit 0`, `"status": "granted"`).
- **`sheba grant --revoke [--cwd <dir>] [--json]`**:
  - Verifies worktree identity (`exit 4` on copied/mismatched identity or lock contention, preserving the original clone's grant and identity record untouched).
  - Inside `state.lock`, removes ONLY `[grants."<clone_id>"]` via `tomledit.py` + `tomllib` semantic-diff verification + atomic `0600` replace — **retaining non-authorizing `[clone_identities."<clone_id>"]`**, `<common-dir>/sheba-clone-id`, and any `[clone_overrides]` intact — and returns `exit 0` (`"status": "revoked"`). Repeating `--revoke` on an already ungranted verified clone returns `exit 0` (`"status": "already_ungranted"`).

---

## 4. Launcher Export & Launch (`export-bin`, `_launch`)

### `sheba export-bin [--bin-dir <dir>] [--dry-run] [--prune] [--force] [--json]`
1. **Pre-Write Collision Check**: Validate syntax (`^[a-z0-9][a-z0-9._-]{0,63}$`) and check ALL four reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) plus ALL configured profile `shim_name`s for duplicates/collisions (`exit 2`, zero writes). `v0.1` exports defaults `sheba-pi` and `sheba-codex` plus configured profile shims.
2. **`--dry-run` Read-Only Ownership Check, Zero-Write & Zero-Lock Guarantee**: Creates zero directories, acquires **zero lock files**, writes zero shim files, and writes zero manifest files. Reads any existing `v1/shims.json` read-only (`exit 6` on corrupt/schema-invalid manifest) and runs the exact marker + SHA-256 ownership check against `directories[canonical_bin_dir]` for every target shim AND every `--prune` candidate — reporting any hand-edited/foreign conflict and exiting **`4`** (matching mutating execution, unless `--force`) while performing zero writes and zero locks.
3. **Locked Manifest Merge & Pre-Write Ownership Re-Check (Mutating Export / `--prune`)**: Acquire `$XDG_STATE_HOME/sheba/state.lock` (`exit 4` on contention), re-read `$XDG_STATE_HOME/sheba/v1/shims.json` inside the lock (`exit 6` on corrupt/schema-invalid manifest), verify BOTH the management marker (`# managed-by: sheba export-bin`) AND on-disk SHA-256 digest against `directories[canonical_bin_dir]` for every existing target shim AND every `--prune` candidate BEFORE mutating disk (`exit 4`, preserving mismatched/foreign files unless `--force`).
4. **Atomic Write & Quoting**: Inside `state.lock`, generate `0700` zero-secret POSIX shims using `shlex.quote(sheba_bin)` (safely handling paths containing single quotes `'`), stage + `fsync` + `os.replace`, then merge ONLY `directories[canonical_bin_dir]` (preserving all other `bin_dir` entries in `ShimManifest.directories`) and atomically replace `0600` `v1/shims.json`. Print expanded absolute shim paths ready to paste into T3 Code.
   ```sh
   #!/bin/sh
   # managed-by: sheba export-bin
   exec '/abs/path/to/sheba' _launch --host pi --profile corp -- "$@"
   ```
5. **JSON Output (`--json`)**:
   ```json
   {
     "schema_version": 1,
     "bin_dir": "/home/user/.local/share/sheba/bin",
     "dry_run": false,
     "entries": [
       { "name": "sheba-pi", "host": "pi", "profile": null, "path": "/home/user/.local/share/sheba/bin/sheba-pi", "action": "create" }
     ]
   }
   ```

### `sheba _launch --host <pi|codex> [--profile <name>] -- [HOST_ARGS...]`
1. **Recursion Guard & Trusted Binary Resolution (Before Project Config)**:
   - Check/increment `SHEBA_SHIM_DEPTH` (`>= 2` -> `exit 2`).
   - Collect the set of known Sheba shim directories: active `export.bin_dir`, the current shim's directory, and every directory recorded in `v1/shims.json` (`ShimManifest.directories.keys()`, if present and readable).
   - If `[hosts.<id>.binary]` is set in validated `0600` `host.toml`: verify it exists and is executable (`exit 5` if missing) and is NOT a Sheba shim (neither inside any known shim dir, matching a shim `(st_dev, st_ino)`, nor carrying `# managed-by: sheba export-bin`; `exit 2` on loop).
   - Otherwise scan `PATH` in order for the native host executable name (`pi`/`codex`): if **zero** matching executables exist on `PATH` -> `exit 5` (missing host); if the first matching executable on `PATH` resolves (by realpath, `(st_dev, st_ino)`, known shim-dir membership across all manifest/export dirs, or Sheba management marker) to a Sheba shim -> **immediately halt with `exit 2` (recursion loop)** before any probe or launch.
2. **Exact Standalone Metadata Probe Passthrough**:
   - Iff `HOST_ARGS` is a single standalone token in `{"--version", "-V", "--help", "-h"}`, immediately `os.execve(real_binary, [real_binary, *HOST_ARGS], minimal_env)` with `minimal_env` containing ONLY `PATH`, `HOME`, `TERM`, `TMPDIR` (if set), and `LC_ALL="C"` — zero extra stdout, zero project/grant checks. Mixed flags (e.g., `--version --model X`) are NOT probes and proceed to Step 3.
3. **Adapter Arg Normalization, Two-Phase Resolution & 3-Category Backend-Isolation Gate**:
   - Adapter normalizes ALL supported short/long aliases and `=` forms (`codex`: full subcommand path including bare interactive, `app-server`, `app-server daemon *`, `app-server proxy`, `remote-control`, `exec-server *`, `exec`, `review`, plus `-p`/`--profile`, `-m`/`--model`, `-c`/`--config`, `-C`/`--cd`, `--remote`, `--code-mode-host`, `--worktree`, `--no-daemon`, `--oss`, `--local-provider`; `pi`: `--cwd`, `--mode rpc`, `-e`) while strictly respecting `--` end-of-options. Codex `--oss` and `--local-provider` fail closed (`exit 2`, unmanaged provider override bypassing Sheba provider routing & endpoint locks).
   - Run Phase 1 merge (`caller-wins` default vs. `profile-wins`) and classify Codex backend execution by **exact full subcommand path + transport flags** into three strict categories:
     1. **Sheba-spawned standalone** (bare `codex` with no subcommand, no `--remote`, no `--worktree` on a pinned version with verified `--no-daemon` such as `0.172.0` — where Sheba ALWAYS injects `--no-daemon` for default, public, and private launches — OR `exec`/`review` without `--remote`/`--worktree` when standalone non-reuse is empirically verified): allows `public` and authorized `granted-projects` profiles under Phase 2 authorization.
     2. **Sheba-spawned foreground reused daemon** (exact foreground `codex app-server` with NO nested `daemon`/`proxy` subcommand, NO `--remote`, NO `--code-mode-host`, and NO `--worktree`): default `sheba-codex` MUST use verified `public`-only `CODEX_HOME` (`[hosts.codex.public]` or Sheba-owned public root), strip **ALL** non-`public` (`granted-projects` **AND** `project-opt-in`) Sheba-declared provider + MCP `env_var`s (even when started from clone A, preserving unrelated T3 session vars), NEVER pass `--profile` to `app-server`, omit clone-scoped `project-opt-in`/`granted-projects` declarations from clone A, and **verify before `os.execve` that every final effective model, provider, instance, and enabled plugin has `visibility == "public"`**. Any profile or explicit CLI request containing a `granted-projects` OR `project-opt-in` item on a reused daemon fails closed (`exit 4`) before `os.execve` when per-thread workspace gating is absent.
     3. **Existing/managed/remote/unverified-isolation backends** (`app-server daemon *`, `app-server proxy`, `remote-control`, `exec-server *`, ANY invocation with `--remote`, `--code-mode-host`, or `--worktree`, ANY unknown subcommand, OR bare `codex`/`exec`/`review` on a version lacking empirically verified standalone non-reuse): client-side `CODEX_HOME` / env scrubbing cannot prove target server isolation (and `--worktree` creates a new host-managed worktree after `execve` that Sheba cannot Phase-2 authorize beforehand), so Sheba MUST **fail closed (`exit 4`) before `os.execve`** for default, public, AND private launches whenever backend isolation or final-worktree Phase 2 authorization cannot be verified.
   - Run Phase 2 Final-State Authorization (conjunctive per-item visibility across transitive dependencies — selecting a model/profile in `<worktree>/sheba.toml`, `clone_overrides`, or active profile opts in to that model and its required `project-opt-in` provider/instance, whereas bare CLI alone NEVER satisfies `project-opt-in` and `project-opt-in` plugins always require explicit `plugins_enable`; `granted-projects` items require `"*"` or exact typed scope `provider:`/`model:`/`plugin:`/`instance:`/`mcp_env:` — plus endpoint locks) on the **exact final normalized `argv` and `effective_cwd` handed to the host** (`exit 4` on denial, `exit 2` on endpoint-lock violation).
4. **Sanitized `os.execve` Handoff**:
   - Inherit caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, etc.), strip every `env_var` in `EffectiveResolution.env_vars_to_scrub` (unauthorized wins on duplicate names), apply verified host env (`PI_OFFLINE=1`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`), **assert `set(final_env.keys()).isdisjoint(EffectiveResolution.env_vars_to_scrub)`**, and verify post-scrub that any required `ProviderRoute.env_var` (`auth_kind == "api-key"`) for the selected provider is present and non-empty in `final_env` (**else fail closed `exit 3` before `os.execve`**, including when scrubbed due to duplicate-name collision with an unauthorized binding). Apply adapter-verified flags (Pi: resolved `(provider, model)`, `--no-extensions` + explicit `-e` for enabled extensions + preserved `--mode rpc`/caller `-e`; Codex: resolved `(model_provider, model)`, `--no-daemon` when enforced for standalone bare `codex`, & `-c 'plugins."<id>@<marketplace>".enabled=true|false'`, NEVER `--profile` on `app-server`), emit zero extra `stdout`, and call `os.execve`.

---

## 5. Capability-Gated Shared Native-File Sync & Recovery (`claim`, `release`, `sync`, `recover`)

- **Pre-Diff Credential-Reference Guard (All Targets, Verified or Unverified)**: Before constructing ANY diff, recording baselines, or writing, check every adapter-declared native auth leaf contains strictly an approved full `$VAR` or `${VAR}` reference; raw plaintext fails closed (`exit 4`, **zero diff output**, zero writes).
- **`sheba claim [--accept-current] [--host pi|codex] [--cwd <dir>]`**:
  - Holds `state.lock`, requires zero unresolved `pending` (`exit 4` if `pending` exists -> run `recover` first), enforces the pre-diff credential-reference guard (`exit 4`), validates that every existing managed on-disk field matches its adapter-declared expected `JsonValueType` (`exit 4` preserving disk & baseline on type mismatch), and updates ONLY `v1/ledger.json` atomically:
    - **Plain `sheba claim`** (without `--accept-current`): valid **ONLY** for `UNOWNED` existing **declared** fields (FR-010 Rows 4 & 5, `needs_claim`), recording `B = C` (`exit 0`); if a field is `UNDECLARED` (Row 2 `unmanaged`) OR already owned with `C != B` (including Row 8 `drifted` AND Row 9 `converged_unrecorded` `C == D != B`), plain `sheba claim` MUST fail closed with `exit 4` preserving ledger and old `B` untouched.
    - **`sheba claim --accept-current`**: valid **ONLY** for FR-010 Row 9 (`converged_unrecorded`, `C == D != B`, zero `pending`), updating `v1/ledger.json` only to `B = C` (`exit 0`); exits `4` on Row 8 `drifted` or any non-Row-9 state.
- **`sheba release [--host pi|codex] [--cwd <dir>]`**:
  - Holds `state.lock`, requires zero unresolved `pending` (`exit 4` if `pending` exists -> run `recover` first), does **NOT** require on-disk managed-field presence or `JsonValueType` match (honoring FR-010 Row 11 `orphaned`: disk file may be missing or externally changed to another JSON type), preserves disk untouched, and removes ONLY the released baseline entries from `v1/ledger.json` atomically (`exit 0`).
- **`sheba sync [--host pi|codex] [--cwd <dir>] [--yes]`**:
  1. Run safe preflight: reject any pre-existing unresolved `pending` intent (`exit 4`, preserving disk, old `B`, existing `pending`, and staged temp file -> run `recover` first), validate managed-field expected `JsonValueType` (`exit 4`, preserving disk & baseline on type mismatch), and run the **pre-diff credential-reference guard** (for ALL targets, admitted or unadmitted): if any adapter-declared native auth leaf contains raw plaintext instead of an approved `$VAR`/`${VAR}` ref, abort immediately (`exit 4`, **zero diff output**, zero writes).
  2. Check `WriteTargetAdmission.admitted` (`L2` exclusive write-window proof + real state-changing `L2` write test; one target never vouches for another). If **unadmitted** (e.g., Target B): output the redacted diff + native command/edit guidance (noting if `D` references a `granted-projects` item that shared/Git file writes are forbidden) and exit `4` with zero writes — never skipping the redacted diff when auth fields are valid refs.
  3. For **admitted** targets, enforce the **shared/Git file private-item fence** before confirmation/staging: if the target is `shared_host_config` or `git_tracked` and planned `create`/`update` (`D`) transitively references any `granted-projects` item, abort with `exit 4` and zero writes (preserving disk and baseline).
  4. If planned `create`/`update` changes exist on an admitted non-private target, require interactive TTY confirmation or explicit `--yes` (`--yes` ONLY replaces interactive confirmation; non-TTY with planned writes without `--yes` exits `4`, zero writes). For `noop` (`C == B == D`), skip confirmation and proceed to Step 5 (returning `exit 0` with zero writes even in non-TTY without `--yes`).
  5. Acquire per-operation host write window + `state.lock`; re-read inputs, grants, ALL affected `models.json`, target physical identity + whole-file digest, and `v1/ledger.json` (verifying zero unresolved `pending` inside the lock as well). Any unresolved `pending`, change, lost window, or multi-instance same-provider different-endpoint mismatch aborts (`exit 4`, zero writes, preserving existing `pending` & temp file).
  6. Apply FR-010 11-row group-atomic decision (`noop` writes zero target & zero ledger bytes and exits `0`), stage `0600` `.sheba-tmp-<key8>-<txid>` + `fsync`, persist `pending`, `os.replace`, advance `B` + identity, clear `pending`.
- **`sheba recover [--host pi|codex] [--cwd <dir>]`**:
  1. **Read-Only Pre-Check & Preflight Snapshot (Boundaries 1 & 4 Fast Path)**: Safe-read `v1/ledger.json` read-only with **zero writes and zero lock-file creation** (`exit 6` on corrupt/schema-invalid ledger). If no ledger/target entry or no unresolved `pending` intent exists (**Boundary 1 / Boundary 4**), return immediately with **`exit 0`, zero writes, and zero lock files** — even when the host write window is unavailable. If an unresolved `pending` record exists, capture a preflight snapshot: **full `v1/ledger.json` raw-byte SHA-256 digest** (covering all targets as well as `pending.txid`), active inputs/config digest, verified grants digest, ALL affected `models.json` digests, and target physical identity + whole-file digest.
  2. **Locked Write-Window Acquisition & Full Re-Read (Only When `pending` Exists)**: Acquire per-operation host exclusive write window + `state.lock`, and **re-read inputs, grants, ALL affected `models.json`, target physical identity + whole-file digest, and `v1/ledger.json`**.
  3. **Exact In-Lock Comparison Against Preflight Snapshot**: If the full `v1/ledger.json` raw-byte SHA-256 digest changed (whether `pending` was concurrently cleared/replaced OR any sibling target in `v1/ledger.json` was modified!), OR if inputs, grants, affected `models.json` (including multi-instance endpoint mismatch), target physical identity/digest, or the active exclusive write window changed or failed -> abort immediately (`exit 4`, zero host writes, preserving disk, ledger, and any active `pending`; Rule 2 MUST NOT advance `B` or clear `pending` when grants, ledger, or affected `models.json` drifted).
  4. When the exact preflight full-ledger digest, snapshot digests, and exclusive write window hold:
     - **Boundary 2 (Rule 1 — pre-state match)**: Parent `(st_dev, st_ino)` + target pre-identity/digest match -> unlink `temp_name` only if matching `staged_identity`, keep old `B`, clear `pending` (`exit 0`).
     - **Boundary 3 (Rule 2 — post-state match)**: Parent `(st_dev, st_ino)` + target `staged_identity` + `expected_digest` match -> advance `B`, update target identity, clear `pending` (`exit 0`).
     - **Rule 3 (conflict / third state / mismatched identity)**: Preserve disk, old `B`, **and `pending`**, exit `4`.
