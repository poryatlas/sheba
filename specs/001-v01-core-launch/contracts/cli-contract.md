# CLI, JSON Report & Shim Contracts (`v0.1`)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md) · **Authoritative Design**: [DESIGN.md](../../../docs/DESIGN.md)

---

## 1. Semantic Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (including read-only `check`/`doctor` reporting `drifted: true` or `runtime_observed.status: "unverified"`). |
| `1` | Reserved for future `sheba check --ci` policy/drift/evidence failures. |
| `2` | Invalid CLI args, closed-schema/unknown key error, cross-layer privilege escalation, broken explicit config path, insecure `host.toml`/`$XDG_CONFIG_HOME/sheba` permissions, invalid/colliding shim name, endpoint-lock rejection, or shim recursion loop. |
| `3` | Missing or unresolvable required host binding, profile, model/plugin ID, or required `env_var` reference. |
| `4` | Visibility/grant denial (ungranted clone, copied main clone, copied linked worktree), shim digest/ownership conflict, `needs_claim`, drift/conflict, post-confirm input change, `state.lock` contention, unresolved `pending`, unsafe target syntax, multi-instance endpoint mismatch, unverified/lost native write window, or `granted-projects` profile targeting ungated reused `codex app-server`. |
| `5` | Missing or incompatible native host binary/version. |
| `6` | Filesystem or internal I/O failure, or corrupt state file. |

---

## 2. Command Surface (`v0.1`)

### Read-Only Commands (Zero Disk Writes, Zero Lock Files)
- **`sheba check [--host pi|codex] [--profile <name>] [--entry <label>] [--cwd <dir>] [--evidence -] [--json]`**
- **`sheba doctor [...]`**: Exact read-model alias for `sheba check`.

**JSON Output Contract (`schema_version: 1`)**:
```json
{
  "schema_version": 1,
  "host": "pi",
  "profile": null,
  "entry": "t3:sheba-pi",
  "effective_cwd": "/abs/path/to/worktree",
  "declared": {
    "provider": "public_default",
    "model": "fast-v2",
    "source_layer": "project",
    "visibility": "public",
    "grant": "not_required"
  },
  "on_disk": {
    "provider": "public_default",
    "model": "fast-v2",
    "source": ".pi/settings.json",
    "drifted": false
  },
  "readiness": {
    "host_binary": { "status": "present", "version": "1.5.0" },
    "env_vars": [{ "name": "CORP_API_KEY", "present": false }],
    "native_oauth": "unverified",
    "host_managed_policy": "unverified"
  },
  "shim": { "name": "sheba-pi", "path": "/abs/path/sheba-pi", "status": "current" },
  "runtime_observed": {
    "status": "unverified",
    "missing": ["session_bound_host_readout"],
    "candidate_causes": ["trust_gate", "explicit_cli_override", "cwd_or_instance_mismatch"]
  },
  "blockers": [],
  "next_action": "Supply redacted thread readout via `sheba check --evidence -` to verify runtime selection."
}
```
- `readiness.env_vars` reports ONLY variable names and boolean `present` — NEVER values!
- `--evidence -` reads a redacted JSON object from `stdin` (`schema_version: 1`, `entry`, `host`, `provider`, `model`, `cwd`, optional `explicit_cli_override`, `trust_status`) and upgrades `runtime_observed.status` to `"passed"` or `"failed"` accordingly.

### Scaffolding & Authorization Commands
- **`sheba init [--cwd <dir>] [--json]`**: Creates minimal public `<worktree>/sheba.toml` only when absent; preserves any existing file untouched (`exit 0`, reporting `created` vs `preserved`).
- **`sheba grant [--cwd <dir>] [--scope <id>...] [--json]`**: Verifies worktree & reverse `gitdir` back-pointer, initializes `<common-dir>/sheba-clone-id` if absent, and atomically records `CloneGrant` in `0600` `host.toml` inside `state.lock`.
- **`sheba grant --revoke [--cwd <dir>] [--json]`**: Atomically removes the current verified clone's grant from `host.toml` inside `state.lock`.

### Launcher Export & Execution Commands
- **`sheba export-bin [--bin-dir <dir>] [--dry-run] [--prune] [--force] [--json]`**:
  1. Compute all default shims (`sheba-pi`, `sheba-codex`) + all configured profile shims; fail closed (`exit 2`, zero writes) on any duplicate or reserved-name collision.
  2. For each target shim: check existing file on disk against marker (`# managed-by: sheba export-bin`) + `v1/shims.json` SHA-256 digest; if mismatched without `--force`, preserve untouched and exit `4`.
  3. Stage `0700` temp file + `fsync` + `os.replace`, then atomically update `v1/shims.json`.
  4. On `--prune`, delete only stale entries recorded in `v1/shims.json` whose on-disk marker + SHA-256 still match (refusing foreign/hand-edited files with `exit 4`).
  5. Print expanded absolute shim paths ready to copy into T3 Code (and return structured list under `--json`).
- **Generated Shim Template (zero secrets)**:
  ```sh
  #!/bin/sh
  # managed-by: sheba export-bin
  exec '/abs/path/to/sheba' _launch --host pi --profile corp -- "$@"
  ```
- **`sheba _launch --host <pi|codex> [--profile <name>] -- [HOST_ARGS...]`**:
  1. **Recursion & Binary Check**: Increment/check `SHEBA_SHIM_DEPTH` (`>= 2` -> `exit 2`); resolve native host binary and compare realpath + `(st_dev, st_ino)` against export bin dir (`exit 2` on loop; `exit 5` if missing).
  2. **Minimal-Env Probe Passthrough**: If `HOST_ARGS` is a standalone probe (`--version`, `-V`, `--help`, `-h`), immediately `os.execve(real_binary, [real_binary, *HOST_ARGS], minimal_env)` where `minimal_env` contains ONLY `PATH`, `HOME`, `TERM`, `TMPDIR` (if set), and `LC_ALL=C` — zero extra stdout, zero config/grant checks.
  3. **Subcommand, Final-`cwd`, Two-Phase Resolution & Fail-Closed Daemon Gate**: Parse host subcommand (`codex app-server`, `codex exec`, `pi --mode rpc`) and explicit `--cwd`/`-C`/`--cd` to determine `effective_cwd`; merge preferences; enforce Fail-Closed Daemon Rule (`sheba-codex app-server` keeps all Sheba-managed env bindings & discoverable Sheba resources `public`-only; `granted-projects` profile targeting `app-server` exits `4`); run Phase 2 Final-State Authorization Gate (`exit 4` if ungranted).
  4. **Sanitized `os.execve`**: Start from caller `os.environ` (preserving `T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`, etc.), **remove every `env_var` declared by any `granted-projects` private provider/MCP in `host.toml` that is not authorized for this launch** (stripping all of them on `public`-only `sheba-codex app-server`), apply verified host env vars (`PI_OFFLINE=1`, `PI_CODING_AGENT_DIR`, `CODEX_HOME`, etc.) and subcommand-supported flags (never passing `--profile` to `codex app-server`; applying launch-time plugin enable/disable), emit zero extra stdout, and `os.execve`.

### Capability-Gated Shared Native-File Write Commands
- **`sheba claim [--accept-current] [--host pi|codex] [--cwd <dir>]`**: Ledger-only under `state.lock`; requires zero unresolved `pending` (`exit 4` -> run `recover` first); sets `B = C` for eligible Row 4/5 (`claim`) or Row 9 (`--accept-current`).
- **`sheba release [--host pi|codex] [--cwd <dir>]`**: Ledger-only under `state.lock`; requires zero unresolved `pending`; drops local claim without touching host files.
- **`sheba sync [--host pi|codex] [--cwd <dir>] [--yes]`**: Requires version-level `L2` write-window admission AND per-operation write-window verification + in-lock re-read + credential-reference projection guard + 11-state `(B, C, D)` check; unverified targets stay read-only (`exit 4` with redacted diff and native guidance).
- **`sheba recover [--host pi|codex] [--cwd <dir>]`**: Inside `state.lock` and verified write window, executes the deterministic 3-rule recovery against `v1/ledger.json` `pending` intent (Rule 1 pre-state clean, Rule 2 post-state commit, Rule 3 fail-closed conflict preserving disk, old `B`, and `pending` with `exit 4`).
