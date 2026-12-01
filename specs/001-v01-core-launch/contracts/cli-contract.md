# CLI, JSON Report & Shim Contracts (`v0.1`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **Config Schemas**: [config-schema.md](config-schema.md)

---

## 1. Semantic Exit Codes & Per-Command Matrix

| Exit Code | Meaning & Triggers |
| --- | --- |
| `0` | Success: zero-config `check`/`doctor`, read-only drift (`drifted: true`), non-destructive `init`, `grant` / idempotent `grant --revoke`, `export-bin`, `claim` / `claim --accept-current` (`C == D != B`, zero `pending`) / `release`, `sync` (`noop` — including non-TTY without `--yes` — or admitted write), `recover` (Boundaries 1/4 no-op or Rule 1/2). |
| `1` | Reserved for future `sheba check --ci` policy/drift/evidence failures. |
| `2` | Invalid CLI args, invalid `--evidence -` JSON/types/unknown keys, closed-schema/unknown key, cross-layer privilege escalation, plaintext key in `host.toml`, broken explicit config path, insecure `host.toml` (`!= 0600`/wrong owner) or config dir (`!= 0700`), invalid/colliding `shim_name`, endpoint-lock violation, or shim recursion loop. |
| `3` | Missing or unresolvable required host binding, profile, model/plugin/instance ID, or required `env_var` reference. |
| `4` | Visibility/grant denial (ungranted clone, copied main clone, copied linked worktree, revoked grant), shim marker/SHA-256 conflict, `needs_claim`, write drift/conflict, non-TTY `sync` with planned `create`/`update` writes without `--yes` (`noop` `C == B == D` exits `0` with zero writes), post-confirm/in-lock input or grant/`models.json` change, `state.lock` contention, unresolved `pending` (including `claim`/`release` blocked by `pending` and `recover` Rule 3 conflict), unsafe target syntax, plaintext credential in native auth leaf (pre-diff), private `granted-projects` write onto shared/Git file, multi-instance endpoint mismatch, unverified/lost write window, or `granted-projects` profile on ungated reused/remote Codex daemon (`app-server` / `daemon` / `remote-control` / `exec-server` / `--remote`) or Codex entrypoint lacking verified standalone (`--no-daemon`) isolation or per-thread authorization. |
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
- When 3-layer config exists, `declared` is an object containing resolved `provider`, `model`, `visibility`, `grant`, `plugins_enabled`, `plugins_disabled`, and `provenance` (redacted source labels).
- **`--evidence -` Stdin Contract (Closed JSON Schema)**:
  - Required keys: `schema_version` (`1`), `entry` (`str`), `host` (`"pi" | "codex"`), `session_id` (`str`, non-empty), `cwd` (`str`, absolute path), `provider` (`str | null`), `model` (`str | null`).
  - Optional keys: `explicit_cli_override` (`bool`), `trust_status` (`"trusted" | "untrusted" | "unknown"`).
  - Invalid JSON, unknown keys, or wrong types MUST fail closed with redacted error (`exit 2`).
  - If `entry` or `host` does NOT match the checked entry/host, `runtime_observed.status` MUST remain `"unverified"` with a mismatch blocker (terminal evidence NEVER upgrades an orchestrator entry).

### `sheba init [--cwd <dir>] [--json]`
- Creates minimal public `<worktree>/sheba.toml` (`schema_version = 1`) only when absent; preserves existing `sheba.toml` byte-for-byte (`exit 0`, returning `status: "created" | "preserved"`).

---

## 3. Authorization (`grant`, `grant --revoke`)

- **`sheba grant [--cwd <dir>] [--scope <id>...] [--json]`**:
  - Verifies Git worktree identity and reverse `gitdir` pointer (`exit 4` on copied linked worktree, reporting that valid Git worktree registration is required before `sheba grant`).
  - Inside `state.lock`, if `<common-dir>/sheba-clone-id` is missing OR already bound in `host.toml` to a **different** `(common_dir_realpath, common_dir_dev, common_dir_ino)` (i.e., a copied main clone `cp -a repoA repoB`), allocates a **new 32-hex `clone_id`** for this copy and writes `[grants.<new_clone_id>]` via the span-preserving TOML editor (`tomledit.py`) + `tomllib` semantic-diff verification + atomic `0600` replace — preserving the original clone's grant and `clone_overrides` untouched (`exit 0`).
- **`sheba grant --revoke [--cwd <dir>] [--json]`**:
  - Verifies worktree identity (`exit 4` on copied/mismatched identity or lock contention).
  - Inside `state.lock`, removes `[grants.<clone_id>]` via `tomledit.py` + `tomllib` semantic-diff verification + atomic `0600` replace (`exit 0`, `"status": "revoked"`). Repeating `--revoke` on an already ungranted verified clone returns `exit 0` (`"status": "already_ungranted"`).

---

## 4. Launcher Export & Launch (`export-bin`, `_launch`)

### `sheba export-bin [--bin-dir <dir>] [--dry-run] [--prune] [--force] [--json]`
1. **Pre-Write Collision Check**: Validate syntax (`^[a-z0-9][a-z0-9._-]{0,63}$`) and check ALL four reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) plus ALL configured profile `shim_name`s for duplicates/collisions (`exit 2`, zero writes). `v0.1` exports defaults `sheba-pi` and `sheba-codex` plus configured profile shims.
2. **Pre-Write Ownership Check**: Against `$XDG_STATE_HOME/sheba/v1/shims.json` (`directories[canonical_bin_dir]`), verify BOTH the management marker (`# managed-by: sheba export-bin`) AND on-disk SHA-256 digest for every existing target shim AND every `--prune` candidate BEFORE mutating disk (`exit 4`, preserving mismatched/foreign files unless `--force`).
3. **`--dry-run` Zero-Write Guarantee**: Creates zero directories, zero locks, zero shim files, and zero manifest files.
4. **Atomic Write & Quoting**: Generate `0700` zero-secret POSIX shims using `shlex.quote(sheba_bin)` (safely handling paths containing single quotes `'`), stage + `fsync` + `os.replace`, then atomically update `0600` `v1/shims.json`. Print expanded absolute shim paths ready to paste into T3 Code.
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
   - Resolve trusted native binary from validated `0600` `host.toml` `[hosts.<id>.binary]` (if present) else `PATH` scan skipping the export `bin_dir`; compare resolved binary realpath and `(st_dev, st_ino)` against export `bin_dir` (`exit 2` on loop; `exit 5` if missing).
2. **Exact Standalone Metadata Probe Passthrough**:
   - Iff `HOST_ARGS` is a single standalone token in `{"--version", "-V", "--help", "-h"}`, immediately `os.execve(real_binary, [real_binary, *HOST_ARGS], minimal_env)` with `minimal_env` containing ONLY `PATH`, `HOME`, `TERM`, `TMPDIR` (if set), and `LC_ALL="C"` — zero extra stdout, zero project/grant checks. Mixed flags (e.g., `--version --model X`) are NOT probes and proceed to Step 3.
3. **Adapter Arg Parsing, Two-Phase Resolution & Fail-Closed Daemon/Backend Gate**:
   - Adapter parses real subcommands (`codex`: bare interactive, `app-server`, `daemon`, `remote-control`, `exec-server`, `exec`, `review`; `pi`: `--mode rpc`, `-e`), `--` end-of-options, effective `cwd` (`--cwd`/`-C`/`--cd`), `--remote`, `--no-daemon`, `--profile`, `--model`, and `-c` overrides.
   - Run Phase 1 merge (`caller-wins` default vs. `profile-wins`), enforce Fail-Closed Daemon/Backend Rule:
     - Reused/remote Codex entrypoints (`app-server`, `daemon`, `remote-control`, `exec-server`, ANY subcommand with `--remote`, or unknown subcommands): default `sheba-codex` stays strictly `public`-only via verified public `CODEX_HOME` and strips ALL declared `granted-projects` provider + MCP `env_var`s even when started from clone A; `granted-projects` profiles fail closed (`exit 4`) before `os.execve` when per-thread workspace gating is absent.
     - Bare `codex` (and `codex exec` / `codex review`) with a `granted-projects` profile: require `--remote` absent AND either empirically verified standalone non-reused execution (injecting `--no-daemon` on verified `0.172.0` bare `codex` with isolated authorized `CODEX_HOME`, or verified standalone execution for `exec`/`review`) OR verified per-thread workspace authorization — otherwise fail closed (`exit 4`) before `os.execve`.
   - Run Phase 2 Final-State Authorization on the **exact final `argv` and `effective_cwd` handed to the host** (`exit 4` on denial, `exit 2` on endpoint-lock violation).
4. **Sanitized `os.execve` Handoff**:
   - Inherit caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, etc.), strip every `env_var` in `EffectiveResolution.env_vars_to_scrub` (unauthorized wins on duplicate names), apply verified host env (`PI_OFFLINE=1`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`), apply adapter-verified flags (Pi: `--no-extensions` + explicit `-e` for enabled extensions + preserved `--mode rpc`/caller `-e`; Codex: verified model, `--no-daemon` when required for standalone private-profile bare `codex`, & `-c 'plugins."<id>@<marketplace>".enabled=true|false'`, NEVER `--profile` on `app-server`), emit zero extra `stdout`, and call `os.execve`.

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
  1. Acquire per-operation host write window + `state.lock`, and **re-read inputs, grants, ALL affected `models.json`, target physical identity + whole-file digest, and `v1/ledger.json`** before applying any recovery rule.
  2. If inputs, grants, affected `models.json` (including multi-instance endpoint mismatch), or the active exclusive write window changed or failed -> abort immediately (`exit 4`, zero host writes, preserving disk, old `B`, and `pending`; Rule 2 MUST NOT advance `B` or clear `pending` when grants or affected `models.json` drifted).
  3. When the in-lock re-read and exclusive write window hold:
     - **Boundary 1 / Boundary 4 (no `pending`)**: No-op (`exit 0`, zero writes; preserves old or committed target and `B`).
     - **Boundary 2 (Rule 1 — pre-state match)**: Parent `(st_dev, st_ino)` + target pre-identity/digest match -> unlink `temp_name` only if matching `staged_identity`, keep old `B`, clear `pending` (`exit 0`).
     - **Boundary 3 (Rule 2 — post-state match)**: Parent `(st_dev, st_ino)` + target `staged_identity` + `expected_digest` match -> advance `B`, update target identity, clear `pending` (`exit 0`).
     - **Rule 3 (conflict / third state / mismatched identity)**: Preserve disk, old `B`, **and `pending`**, exit `4`.
