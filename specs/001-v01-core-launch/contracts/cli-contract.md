# CLI, JSON Report & Shim Contracts (`v0.1`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **Config Schemas**: [config-schema.md](config-schema.md)

---

## 1. Semantic Exit Codes & Per-Command Matrix

| Exit Code | Meaning & Triggers |
| --- | --- |
| `0` | Success: zero-config `check`/`doctor`, read-only drift (`drifted: true`), non-destructive `init`, `grant` / idempotent `grant --revoke`, `export-bin`, `claim` / `claim --accept-current` (`C == D != B`, zero `pending`) / `release`, `sync` (`noop` — including non-TTY without `--yes` — or admitted write), `recover` (Boundaries 1/4 no-op or Rule 1/2). |
| `1` | Reserved for future `sheba check --ci` policy/drift/evidence failures. |
| `2` | Invalid CLI args, invalid `--evidence -` JSON/types/unknown keys, closed-schema/unknown key, reserved env-var collision in `ProviderRoute.env_var`/`McpEnvBinding.env_var`, cross-layer privilege escalation, plaintext key in `host.toml`, broken explicit config path, insecure `host.toml` (`!= 0600`/wrong owner) or config dir (`!= 0700`), invalid/colliding `shim_name`, endpoint-lock violation, or shim recursion loop. |
| `3` | Missing or unresolvable required host binding, profile, model/plugin/instance ID, or required `env_var` reference. |
| `4` | Visibility/grant denial (ungranted clone, copied main clone, copied linked worktree, revoked grant), shim marker/SHA-256 conflict, `needs_claim`, write drift/conflict, non-TTY `sync` with planned `create`/`update` writes without `--yes` (`noop` `C == B == D` exits `0` with zero writes), post-confirm/in-lock input or grant/`models.json` change, `state.lock` contention, unresolved `pending` (including `claim`/`release` blocked by `pending` and `recover` Rule 3 conflict), unsafe target syntax, plaintext credential in native auth leaf (pre-diff), private `granted-projects` write onto shared/Git file, multi-instance endpoint mismatch, unverified/lost write window, or `granted-projects` profile on ungated reused/remote/unverified-standalone Codex backend (`app-server` / `daemon` / `remote-control` / `exec-server` / `--remote` / unknown subcommand / bare `codex` or `exec`/`review` lacking verified standalone isolation or per-thread authorization). |
| `5` | Missing or incompatible native host binary/version required for launch. |
| `6` | Filesystem/internal I/O failure or corrupt persisted state (`v1/ledger.json` / `v1/shims.json`). |

---

## 2. Read-Only Diagnostics & Scaffolding (`check`, `doctor`, `init`)

### `sheba check [--host pi|codex] [--profile <name>] [--entry <label>] [--cwd <dir>] [--evidence -] [--json]`
- **`sheba doctor [...]`**: Exact read-model alias for `sheba check`.
- **Zero-Write Guarantee**: Performs zero disk writes, creates zero lock files, and reads host versions strictly via proven zero-write metadata methods (reporting `version: null, status: "unverified"` whenever a write-free version readout is unavailable — never invoking write-capable host `--version` paths).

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
    "host_managed_policy": { "verdict": "unverified", "source": null }
  },
  "shim": { "name": "sheba-pi", "path": "/abs/path/sheba-pi", "status": "missing" },
  "runtime_observed": {
    "status": "unverified",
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
  - `on_disk.baseline_status`: `"missing" | "matched" | "drifted" | "pending" | "invalidated"`.
  - `readiness.host_binary.status`: `"available" | "missing" | "unverified"`.
  - `readiness.host_managed_policy.verdict`: `"none" | "enforced" | "unverified"`.
  - `shim.status`: `"missing" | "current" | "stale" | "conflict"`.
  - `runtime_observed.status`: `"observed" | "unverified"`.
- When 3-layer config exists, `declared` is an object containing resolved `provider`, `model`, `visibility`, `grant`, `plugins_enabled`, `plugins_disabled`, and `provenance` (redacted source labels).
- **`--evidence -` Stdin Contract (Closed JSON Schema)**:
  - Required keys: `schema_version` (`1`), `entry` (`str`), `host` (`"pi" | "codex"`), `session_id` (`str`, non-empty), `cwd` (`str`, absolute path), `provider` (`str | null`), `model` (`str | null`).
  - Optional keys: `explicit_cli_override` (`bool`), `trust_status` (`"trusted" | "untrusted" | "unknown"`).
  - Invalid JSON, unknown keys, or wrong types MUST fail closed with redacted error (`exit 2`).
  - Matching rule: `entry`, `host`, AND canonical `realpath(cwd)` MUST match the checked `entry`, `host`, and canonical `effective_cwd`. If ANY of `entry`, `host`, or canonical `cwd` mismatches, `runtime_observed.status` MUST remain `"unverified"` with an explicit mismatch blocker (terminal evidence NEVER upgrades an orchestrator entry, and worktree A's readout NEVER vouches for worktree B). When matched, `runtime_observed` retains the verified `session_id` and canonical `cwd`.

### `sheba init [--cwd <dir>] [--json]`
- Creates minimal public `<worktree>/sheba.toml` (`schema_version = 1`) only when absent; preserves existing `sheba.toml` byte-for-byte (`exit 0`, returning `status: "created" | "preserved"`).

---

## 3. Authorization (`grant`, `grant --revoke`)

- **`sheba grant [--cwd <dir>] [--scope <id>...] [--json]`**:
  - Verifies Git worktree identity and reverse `gitdir` pointer (`exit 4` on copied linked worktree, reporting that valid Git worktree registration is required before `sheba grant`).
  - Omitting `--scope` defaults to `scopes = ["*"]`.
  - Inside `state.lock`, resolves `clone_id` and mutates `0600` `host.toml` via `tomledit.py` + `tomllib` semantic-diff verification + atomic `0600` replace:
    1. **Initial grant** (no `<common-dir>/sheba-clone-id`): allocates a new 32-hex `clone_id`, writes `<common-dir>/sheba-clone-id`, creates `[grants."<clone_id>"]` with the requested `scopes` (default `["*"]`), returns `exit 0` (`"status": "granted"`).
    2. **Re-grant after `--revoke`** (existing `<common-dir>/sheba-clone-id` not currently in `host.toml` `[grants]`): reuses the verified clone's existing `clone_id` (preserving any `[clone_overrides."<clone_id>"]`), recreates `[grants."<clone_id>"]` bound to current `(common_dir_realpath, common_dir_dev, common_dir_ino)` with requested `scopes` (default `["*"]`), returns `exit 0` (`"status": "granted"`).
    3. **Repeat `grant` on already-granted verified clone** (same `(common_dir_realpath, common_dir_dev, common_dir_ino)`): atomically **replaces** `scopes` with the requested `--scope` list (or `["*"]` if omitted) and refreshes `granted_at` (explicit replacement, never silent union), returns `exit 0` (`"status": "updated"` or `"unchanged"`).
    4. **Re-grant on a `cp -a` copied main clone** (existing `<common-dir>/sheba-clone-id` already bound in `host.toml` to a **different** `(common_dir_realpath, common_dir_dev, common_dir_ino)`): allocates a **new 32-hex `clone_id`** for this copy, writes it to the copy's `<common-dir>/sheba-clone-id`, and creates `[grants."<new_clone_id>"]` — preserving the original clone's grant and `clone_overrides` untouched (`exit 0`, `"status": "granted"`).
- **`sheba grant --revoke [--cwd <dir>] [--json]`**:
  - Verifies worktree identity (`exit 4` on copied/mismatched identity or lock contention, preserving the original clone's grant untouched).
  - Inside `state.lock`, removes `[grants."<clone_id>"]` via `tomledit.py` + `tomllib` semantic-diff verification + atomic `0600` replace (keeping `<common-dir>/sheba-clone-id` and any `[clone_overrides]` intact) and returns `exit 0` (`"status": "revoked"`). Repeating `--revoke` on an already ungranted verified clone returns `exit 0` (`"status": "already_ungranted"`).

---

## 4. Launcher Export & Launch (`export-bin`, `_launch`)

### `sheba export-bin [--bin-dir <dir>] [--dry-run] [--prune] [--force] [--json]`
1. **Pre-Write Collision Check**: Validate syntax (`^[a-z0-9][a-z0-9._-]{0,63}$`) and check ALL four reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) plus ALL configured profile `shim_name`s for duplicates/collisions (`exit 2`, zero writes). `v0.1` exports defaults `sheba-pi` and `sheba-codex` plus configured profile shims.
2. **`--dry-run` Zero-Write & Zero-Lock Guarantee**: Creates zero directories, acquires **zero lock files**, writes zero shim files, and writes zero manifest files (reading any existing `v1/shims.json` strictly read-only).
3. **Locked Manifest Merge & Pre-Write Ownership Check (Mutating Export / `--prune`)**: Acquire `$XDG_STATE_HOME/sheba/state.lock` (`exit 4` on contention), re-read `$XDG_STATE_HOME/sheba/v1/shims.json` inside the lock (`exit 6` on corrupt/schema-invalid manifest), verify BOTH the management marker (`# managed-by: sheba export-bin`) AND on-disk SHA-256 digest against `directories[canonical_bin_dir]` for every existing target shim AND every `--prune` candidate BEFORE mutating disk (`exit 4`, preserving mismatched/foreign files unless `--force`).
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
3. **Adapter Arg Normalization, Two-Phase Resolution & Actual-Backend-Reuse Gate**:
   - Adapter normalizes ALL supported short/long aliases and `=` forms (`codex`: bare interactive, `app-server`, `daemon`, `remote-control`, `exec-server`, `exec`, `review`, `-p`/`--profile`, `-m`/`--model`, `-c`/`--config`, `-C`/`--cd`, `--remote`, `--no-daemon`; `pi`: `--cwd`, `--mode rpc`, `-e`) while strictly respecting `--` end-of-options.
   - Run Phase 1 merge (`caller-wins` default vs. `profile-wins`) and select Codex isolation strictly by **actual backend reuse**:
     - **Bare `codex` (default `sheba-codex`, public profile, OR private profile) without `--remote`**: when the pinned Codex version supports verified standalone `--no-daemon` (e.g., `0.172.0`), inject `--no-daemon` so neither default nor private launches attach to an already-running shared daemon. If standalone `--no-daemon` is NOT verified for that version, default/public bare `codex` falls back to the **full reused-daemon isolation path** below, while any `granted-projects` private profile fails closed (`exit 4`).
     - **Reused/remote/unknown Codex entrypoints** (`app-server`, `app-server daemon`, `remote-control`, `exec-server`, ANY subcommand with `--remote`, unknown subcommands, or `exec`/`review` when standalone non-reuse is unverified): default `sheba-codex` / `public` launches MUST use a verified `public`-only `CODEX_HOME` (`[hosts.codex.public]` or Sheba-owned public root) AND strip **ALL** declared `granted-projects` provider + MCP `env_var`s (even when started from clone A), never passing `--profile` to `app-server`; any `granted-projects` profile fails closed (`exit 4`) before `os.execve` when per-thread workspace gating is absent.
   - Run Phase 2 Final-State Authorization (conjunctive per-item visibility across transitive dependencies + endpoint locks) on the **exact final normalized `argv` and `effective_cwd` handed to the host** (`exit 4` on denial, `exit 2` on endpoint-lock violation).
4. **Sanitized `os.execve` Handoff**:
   - Inherit caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, etc.), strip every `env_var` in `EffectiveResolution.env_vars_to_scrub` (unauthorized wins on duplicate names), apply verified host env (`PI_OFFLINE=1`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`), apply adapter-verified flags (Pi: resolved `(provider, model)`, `--no-extensions` + explicit `-e` for enabled extensions + preserved `--mode rpc`/caller `-e`; Codex: resolved `(model_provider, model)`, `--no-daemon` when enforced for standalone bare `codex`, & `-c 'plugins."<id>@<marketplace>".enabled=true|false'`, NEVER `--profile` on `app-server`), **assert `set(final_env.keys()).isdisjoint(EffectiveResolution.env_vars_to_scrub)`** immediately before handoff (fail-closed abort if violated), emit zero extra `stdout`, and call `os.execve`.

---

## 5. Capability-Gated Shared Native-File Sync & Recovery (`claim`, `release`, `sync`, `recover`)

- **Pre-Diff Credential-Reference Guard (All Targets, Verified or Unverified)**: Before constructing ANY diff, recording baselines, or writing, check every adapter-declared native auth leaf contains strictly an approved full `$VAR` or `${VAR}` reference; raw plaintext fails closed (`exit 4`, **zero diff output**, zero writes).
- **`sheba claim [--accept-current] [--host pi|codex] [--cwd <dir>]`** & **`sheba release [--host pi|codex] [--cwd <dir>]`**:
  - Hold `state.lock`, require zero unresolved `pending` (`exit 4` if `pending` exists -> run `recover` first), update ONLY `v1/ledger.json` atomically (`exit 0`; `--accept-current` valid for FR-010 Row 9 `C == D != B` only, exiting `4` on Row 8 `drifted`).
- **`sheba sync [--host pi|codex] [--cwd <dir>] [--yes]`**:
  1. Run safe preflight and the **pre-diff credential-reference guard** (for ALL targets, admitted or unadmitted): if any adapter-declared native auth leaf contains raw plaintext instead of an approved `$VAR`/`${VAR}` ref, abort immediately (`exit 4`, **zero diff output**, zero writes).
  2. Check `WriteTargetAdmission.admitted` (`L2` exclusive write-window proof + real state-changing `L2` write test; one target never vouches for another). If **unadmitted** (e.g., Target B): output the redacted diff + native command/edit guidance (noting if `D` references a `granted-projects` item that shared/Git file writes are forbidden) and exit `4` with zero writes — never skipping the redacted diff when auth fields are valid refs.
  3. For **admitted** targets, enforce the **shared/Git file private-item fence** before confirmation/staging: if the target is `shared_host_config` or `git_tracked` and planned `create`/`update` (`D`) transitively references any `granted-projects` item, abort with `exit 4` and zero writes (preserving disk and baseline).
  4. If planned `create`/`update` changes exist on an admitted non-private target, require interactive TTY confirmation or explicit `--yes` (`--yes` ONLY replaces interactive confirmation; non-TTY with planned writes without `--yes` exits `4`, zero writes). For `noop` (`C == B == D`), skip confirmation and proceed to Step 5 (returning `exit 0` with zero writes even in non-TTY without `--yes`).
  5. Acquire per-operation host write window + `state.lock`; re-read inputs, grants, ALL affected `models.json`, target physical identity + whole-file digest, and `v1/ledger.json`. Any change, lost window, or multi-instance same-provider different-endpoint mismatch aborts (`exit 4`, zero writes).
  6. Apply FR-010 11-row group-atomic decision (`noop` writes zero target & zero ledger bytes and exits `0`), stage `0600` `.sheba-tmp-<key8>-<txid>` + `fsync`, persist `pending`, `os.replace`, advance `B` + identity, clear `pending`.
- **`sheba recover [--host pi|codex] [--cwd <dir>]`**:
  1. **Read-Only Pre-Check (Boundaries 1 & 4 Fast Path)**: Safe-read `v1/ledger.json` read-only with **zero writes and zero lock-file creation** (`exit 6` on corrupt/schema-invalid ledger). If no ledger/target entry or no unresolved `pending` intent exists (**Boundary 1 / Boundary 4**), return immediately with **`exit 0`, zero writes, and zero lock files** — even when the host write window is unavailable.
  2. **Locked Write-Window Acquisition & Full Re-Read (Only When `pending` Exists)**: Acquire per-operation host exclusive write window + `state.lock`, and **re-read inputs, grants, ALL affected `models.json`, target physical identity + whole-file digest, and `v1/ledger.json`** before applying any recovery rule.
  3. If `pending` was already cleared concurrently inside the lock -> no-op (`exit 0`, zero writes). If inputs, grants, affected `models.json` (including multi-instance endpoint mismatch), or the active exclusive write window changed or failed -> abort immediately (`exit 4`, zero host writes, preserving disk, old `B`, and `pending`; Rule 2 MUST NOT advance `B` or clear `pending` when grants or affected `models.json` drifted).
  4. When the in-lock re-read and exclusive write window hold:
     - **Boundary 2 (Rule 1 — pre-state match)**: Parent `(st_dev, st_ino)` + target pre-identity/digest match -> unlink `temp_name` only if matching `staged_identity`, keep old `B`, clear `pending` (`exit 0`).
     - **Boundary 3 (Rule 2 — post-state match)**: Parent `(st_dev, st_ino)` + target `staged_identity` + `expected_digest` match -> advance `B`, update target identity, clear `pending` (`exit 0`).
     - **Rule 3 (conflict / third state / mismatched identity)**: Preserve disk, old `B`, **and `pending`**, exit `4`.
