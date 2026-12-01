# Feature Specification: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Feature Branch**: `001-v01-core-launch`

**Created**: 2026-12-01

**Status**: Draft

**Input**: Authoritative `v0.1` scope from [DESIGN.md](../../docs/DESIGN.md), [ROADMAP.md](../../ROADMAP.md), and [Constitution v1.1.0](../../.specify/memory/constitution.md): 3-layer config & fail-closed visibility/grants, Day-1 read-only diagnostics (`check`/`doctor`) and minimal `init`, Pi & Codex launch-time management (models, profiles, plugin enable/disable), T3-Code-callable launcher export (`export-bin` + `_launch`), zero-secret-open boundaries, and independently capability-gated native-file sync (`claim`/`release`/`sync`/`recover`).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Zero-Config Inspection, Readiness & Minimal Scaffolding (Priority: P1)

A developer working in any local repository runs a read-only check before creating any Sheba configuration, sees what Pi or Codex configuration is on disk, whether host binaries, provider URLs, and declared environment variables are ready, why runtime behavior might diverge across terminal and orchestrator entries, and receives blocker reasons plus one concrete next action. When ready to opt in, they initialize a minimal public project declaration without risking any existing file.

**Why this priority**: Gives immediate Day-1 value with zero setup cost and establishes the single read/error model shared by every downstream workflow.

**Independent Test**: Run `sheba check --json` (and `sheba doctor --json`) in a fresh repository with no Sheba config or state directory and verify accurate `Declared` (`null`), `On-Disk`, zero-secret readiness, `Runtime Observed` (`unverified` unless `--evidence -` is supplied), blocker reasons, one executable `next_action`, zero disk writes, and zero lock-file creation; then run `sheba init` once on an empty repository and once where `sheba.toml` already exists.

**Acceptance Scenarios**:

1. **Given** a repository with native Pi or Codex files and no Sheba configuration, **When** the developer runs `sheba check --json` or `sheba doctor --json`, **Then** the command exits `0`, performs zero disk writes, creates zero lock files, separates `Declared` (`null`), `On-Disk`, `Runtime Observed` (`unverified`), reports only whether provider URLs are missing and whether declared environment variable names are present (never values; native OAuth stays `unverified`), lists blocker reasons, and emits one executable `next_action`.
2. **Given** a redacted session-bound readout piped via `--evidence -`, **When** the developer runs `sheba check --evidence - --json`, **Then** `Runtime Observed` reflects the supplied session evidence for that entry without guessing from disk state and without allowing terminal evidence to vouch for an orchestrator session.
3. **Given** a repository where on-disk host files differ from a recorded baseline, **When** the developer runs `sheba check --json` or `sheba doctor --json`, **Then** the command still exits `0` and reports `drifted: true` with zero disk writes.
4. **Given** a repository without a project declaration, **When** the developer runs `sheba init`, **Then** Sheba creates a minimal public `sheba.toml`; **When** `sheba init` is re-run where `sheba.toml` already exists, **Then** Sheba preserves the existing file byte-for-byte.

---

### User Story 2 - Three-Tier Config, Visibility Policies & Copy-Safe Clone Grants (Priority: P1)

A developer shares portable defaults, model templates, profiles, and public plugin selections in a Git-synced global config, keeps private endpoints, host binary paths, credential environment variable names, visibility rules, and per-clone overrides in a private machine-local config, and declares project-level defaults in each repository. Private providers and bindings stay invisible to ungranted repositories until explicitly authorized for a verified repository clone, and revoking a grant blocks subsequent private access cleanly.

**Why this priority**: Enforces the core multi-repo security and configuration layering model that every launcher and sync command depends on.

**Independent Test**: Compose all three config layers with `public`, `project-opt-in`, and `granted-projects` items; verify preference precedence (including `caller-wins` vs. `profile-wins`), Phase 2 transitive dependency and endpoint-lock checks, privilege-escalation rejection (`exit 2`), `grant` -> registered linked worktree inheritance -> copied main clone & copied linked worktree denial (`exit 4`), and `grant --revoke` blocking subsequent private requests.

**Acceptance Scenarios**:

1. **Given** conflicting values for the same field across Global defaults, Machine-Local defaults, Project `sheba.toml`, Machine-Local per-clone overrides, a selected Profile, and explicit CLI args, **When** Sheba resolves effective configuration, **Then** Phase 1 merges preferences in that order with field-level source provenance, honoring default `caller-wins` (CLI beats profile) and explicit `profile-wins` (profile beats CLI), and Phase 2 enforces visibility, grants, transitive dependencies (such as model -> provider -> endpoint), and endpoint locks on the final effective selection and final host `cwd`/args (`exit 4` on missing private grant, `exit 2` on endpoint-lock violation).
2. **Given** a resource or plugin marked `project-opt-in`, **When** a project does not enable it, **Then** it is unavailable by default; **When** explicitly enabled by `<worktree>/sheba.toml`, machine per-clone override, or active profile AND permitted by host and grant policy, **Then** it becomes available.
3. **Given** a machine-private provider or plugin whose `visibility` is omitted or set to `granted-projects`, **When** an ungranted repository references it (directly, via profile, or via CLI override), **Then** Sheba fails closed with exit `4` and forwards zero private bindings.
4. **Given** an untrusted project `sheba.toml` declaring raw `base_url`, `env_var`, plaintext secrets, host binary paths, shell commands, or `..` path escapes, **When** Sheba loads the configuration, **Then** it fails closed with exit `2`.
5. **Given** a repository authorized via `sheba grant`, **When** the developer works in a registered Git linked worktree of that repository, **Then** the grant is recognized; **When** either the main clone OR a linked worktree is filesystem-copied (`cp -a`), **Then** both copies fail closed (`exit 4`) and the copied linked worktree reports that proper Git worktree registration is required before `sheba grant`; **When** the developer runs `sheba grant --revoke`, **Then** subsequent private requests from both the original clone and its registered linked worktree fail closed (`exit 4`).

---

### User Story 3 - T3 Code Exported Launchers & Safe Host Launch (Priority: P1)

A developer exports lightweight executable launchers for Pi and Codex (both default host shims and named profile shims), receives copy-ready expanded absolute paths to paste into T3 Code, and launches unmodified native Pi and Codex binaries cleanly with resolved models, profiles, and launch-time plugin enable/disable — without leaking private bindings into reused multi-thread `codex app-server` processes or breaking T3 binary discovery probes.

**Why this priority**: Solves the primary daily T3 Code integration workflow safely at launch time without waiting on shared-file write-window proofs.

**Independent Test**: Run `sheba export-bin --dry-run` (zero writes) and `sheba export-bin`, verify reserved/profile `shim_name` collision rejection (`exit 2`), marker + SHA-256 digest protection on refresh/`--prune` (`exit 4`), recursion/binary checks preceding standalone minimal-env probes (`--version`, `-V`, `--help`, `-h`, plus mixed-arg non-probe handling), Pi `PI_OFFLINE=1` + `--mode rpc` + extension args + T3 session env + zero extra stdout, launch-time plugin enable/disable on both Pi and Codex, unauthorized private `env_var` scrubbing on normal launches, and sequential authorized/unauthorized clones entering the same started `sheba-codex app-server` instance.

**Acceptance Scenarios**:

1. **Given** configured hosts and named profiles, **When** the developer runs `sheba export-bin --dry-run`, **Then** Sheba previews planned exports and performs zero directory, shim, or manifest writes; **When** running `sheba export-bin`, **Then** Sheba pre-checks all four reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) and all configured profile `shim_name`s for invalid syntax or collisions (`exit 2`, zero writes on conflict), exports `v0.1` default (`sheba-pi`, `sheba-codex`) and profile shims containing zero secrets, records generated SHA-256 digests, and prints expanded absolute paths ready to paste into T3 Code.
2. **Given** a previously exported shim whose management marker or on-disk SHA-256 digest no longer matches the recorded manifest (user hand-edit or foreign executable), **When** the developer runs `sheba export-bin` refresh or `--prune`, **Then** Sheba preserves the file untouched and exits `4` unless explicitly overridden.
3. **Given** a launcher invoked from an ungranted directory with standalone `--version`, `-V`, `--help`, or `-h`, **When** recursion and trusted host-binary checks pass, **Then** Sheba hands off immediately with a fixed minimal environment (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL=C`, zero ambient private credentials, zero extra stdout) before any config or grant check; **When** invoked with mixed flags (such as `--version --model corp-fast`), **Then** it is NOT treated as a standalone probe and runs full config resolution and authorization.
4. **Given** a parent environment pre-populated with synthetic `host.toml` `granted-projects` private `env_var`s and T3 session variables (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`), **When** T3 Code launches Pi via a granted profile shim with `--mode rpc` and extension flags, **Then** Sheba hands off transparently to the native Pi binary with `PI_OFFLINE=1`, verbatim `--mode rpc` and extension flags, preserved T3 session variables, zero extra stdout bytes, enabled/disabled declared plugins, and every unauthorized private provider/MCP `env_var` stripped from the child environment.
5. **Given** a parent environment containing a synthetic `host.toml` `granted-projects` private `env_var`, **When** a developer launches `sheba-codex app-server` (or any reused/remote Codex entrypoint: `app-server`, `app-server daemon`, `remote-control`, `exec-server`, `--remote`, unknown subcommands, or bare `codex` without verified standalone `--no-daemon` isolation) — even starting from authorized clone A — and sequentially connects clone A and unauthorized clone B to that same started `app-server` instance, **Then** Sheba strips **all** `host.toml` `granted-projects` private provider/MCP `env_var`s, keeps all discoverable Sheba configs and resources strictly `public`-only via a verified public discovery root, never passes `--profile` to `codex app-server`, and rejects launching a `granted-projects` profile shim (`codex-corp`) with exit `4` whenever standalone non-reused isolation or active per-thread workspace gating is absent.

---

### User Story 4 - Zero-Secret-Open & Safe Local Filesystem Boundaries (Priority: P2)

A security-conscious developer uses every `v0.1` command on a shared/no-`sudo` workstation knowing that Sheba never opens native credential or session files prior to handing off to the native host, rejects insecure machine-config permissions and plaintext secrets, and refuses path-escape, symlink, hardlink, and non-regular file tricks across all authorized local data-file opens.

**Why this priority**: Protects user credentials and workstation integrity across all `v0.1` read, export, launch, and sync paths.

**Independent Test**: Execute `check`, `doctor`, `init`, `grant`, `export-bin`, `_launch` (up to native host handoff), and `sync` in an isolated environment with synthetic canary credential/session files under dual-layer auditing (in-process + OS-level open tracing with positive controls), insecure `0644 host.toml`, plaintext key in `host.toml`, and symlink/hardlink/escape targets across config, state, native mixed config, and read-only trust/policy files.

**Acceptance Scenarios**:

1. **Given** synthetic canary credential and session files (`auth.json`, `sessions/`), **When** any `v0.1` Sheba command runs (bounded up to successful native host handoff for `_launch`), **Then** Sheba performs zero readable opens on those files and leaks zero canary values to stdout, stderr, JSON, or exported shims.
2. **Given** a machine-local `host.toml` with wrong owner, mode other than `0600`, parent config directory not `0700`, plaintext API key, or syntax error, **When** any Sheba command loads machine-local config, **Then** it fails closed with exit `2` without revealing raw private URLs, secrets, or line text (parse errors report redacted coordinates `local.line.X.column.Y` only).
3. **Given** a symlink, hardlink, non-regular file, or `..` traversal for any local data file under an authorized root (Sheba configs, state files, native mixed configs, or read-only trust/managed-policy files), **When** Sheba accesses that path, **Then** it refuses access cleanly and never follows the link outside the authorized root; read-only trust/policy reads extract only verdict and source (while Git directory identity and host executable resolution follow their own explicit verification contracts without exempting data-file reads).

---

### User Story 5 - Capability-Gated Shared Native-File Sync & Recovery (Priority: P3)

When a developer also wants direct non-shim invocations to pick up a managed setting on disk, Sheba updates a shared mutable native host file ONLY if that exact `host@version x target` has verified write-window admission; otherwise it stays read-only with redacted diffs and native guidance without stalling `v0.1` launch delivery. For write-admitted targets, Sheba prevents silent overwrites of hand-edits, protects against unexpected plaintext credentials in native auth fields, and recovers deterministically across every crash boundary.

**Why this priority**: Keeps `v0.1` launch workflows unblocked while providing airtight drift protection and crash recovery wherever shared native writes are admitted.

**Independent Test**: Verify Target A (admitted) vs. Target B (unverified) never vouch for each other; for a write-admitted target, verify every row of the 3-way `(B, C, D)` decision table, credential-reference projection guard, byte-preserving JSON edits, multi-instance same-provider different-endpoint blocking, per-operation write-window & in-lock re-read aborts, ledger-only `claim`/`claim --accept-current`/`release` (all blocked by `pending`), inode-replacement invalidation, and all 4 crash boundaries + 3-rule `recover`.

**Acceptance Scenarios**:

1. **Given** Target A has both empirical `L2` exclusive write-window proof AND a real state-changing `L2` write test while Target B lacks either proof, **When** the developer runs `sheba sync` for Target B, **Then** Target A's admission never vouches for Target B; Target B performs zero disk writes (`exit 4`) — if Target B's adapter-declared native auth field contains raw plaintext credentials, Sheba fails closed (`exit 4`) **before generating any diff** (asserting zero diff output); otherwise Target B outputs a redacted diff plus native command guidance.
2. **Given** a write-admitted target where `B` is the ledger baseline, `C` is the current disk value, and `D` is the desired value, **When** `sheba sync`, `claim`, `claim --accept-current`, or `release` runs, **Then** outcomes follow the normative 3-way table in FR-010: unowned existing fields require `claim` (`exit 4`); `noop` (`C == B == D`) writes zero bytes; external drift (`C != B`) preserves disk and blocks conflicting sibling writes (`exit 4`); `converged_unrecorded` (`C == D != B`, zero `pending`) succeeds (`exit 0`) via explicit `claim --accept-current` updating ledger only; `create`/`update` never writes `granted-projects` private items into shared or Git-tracked files; and unexpected plaintext credentials in an adapter-declared native auth field fail closed (`exit 4`, zero diff) before diff, baseline recording, or write.
3. **Given** a write-admitted target during `sync` or `recover`, **When** inputs, grants, affected `models.json`, target physical identity/whole-file digest, or ledger change between confirmation and lock re-read — or the current operation's exclusive write window cannot be held — **Then** Sheba aborts with exit `4` and zero host-file writes.
4. **Given** interruptions across all 4 commit boundaries, **When** recovery and ledger commands run:
   - **Boundary 1 (before persisting `pending`)**: No `pending` record exists; old target and old `B` remain intact, and running `sheba recover` leaves both unchanged (`exit 0`, zero writes).
   - **Boundary 2 (after staging temp & persisting `pending`, before replacing target)**: `claim`, `claim --accept-current`, and `release` all exit `4`; `sheba recover` Rule 1 (pre-state match) cleans the matching temp and clears `pending` keeping old `B` (`exit 0`).
   - **Boundary 3 (after replacing target, before committing new `B` & clearing `pending`)**: `claim`, `claim --accept-current`, and `release` all exit `4`; `sheba recover` Rule 2 (post-state match) advances `B`, updates identity, and clears `pending` (`exit 0`), while Rule 3 (any third state/conflict/mismatched identity) preserves disk, old `B`, **and `pending`** (`exit 4`).
   - **Boundary 4 (after committing new `B` & clearing `pending`)**: No `pending` record exists; committed target and new `B` remain intact, and re-running `sheba recover` leaves both unchanged (`exit 0`, zero writes).

### Edge Cases

- What happens when `sheba _launch` receives an explicit `--cwd` or `-C`/`--cd` pointing to an ungranted directory while invoked from a granted directory? Phase 2 authorization evaluates the **final host `cwd`**: if the effective selection requests any `granted-projects` private item, the launch fails closed (`exit 4`); if the effective selection is strictly `public`, the launch succeeds normally.
- What happens when `PATH` resolves a native host binary back to a Sheba-exported shim? The recursion guard halts immediately with exit `2` before any probe or launch.
- What happens when an explicit config path is broken or unreadable, or `host.toml` has a syntax error? Broken explicit paths and `host.toml` syntax errors exit `2` (with redacted `local.line.X.column.Y` coordinates for `host.toml`, never echoing raw URLs or lines).
- What happens when a repository has two Pi instances sharing `.pi/settings.json` whose `models.json` bind the same provider name to different endpoints? Sheba preserves external `models.json` untouched and blocks the shared write (`exit 4`).
- What happens when a previously claimed target file is externally replaced with identical bytes on a different physical file identity (without an active `pending` intent), or the ledger is lost? Prior claim invalidates and the next `sync` returns `needs_claim` (`exit 4`) without overwriting disk.
- What happens when a required host binary (`pi` or `codex`) or OS-level open tracer is unavailable in a test environment? The suite records `BLOCKED` and leaves the corresponding capability `unverified` (never `PASS`, and the affected release gate remains unmet).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST provide read-only `sheba check [--json]` (and identical read-model alias `sheba doctor [--json]`) operating with zero disk writes and zero lock-file creation, separating `Declared`, `On-Disk` + zero-secret readiness (missing URL and `env_var` presence only; native OAuth stays `unverified`), `Runtime Observed` (supporting `--evidence -`; terminal evidence never vouches for orchestrator sessions), host-managed policies, blocker reasons, and one executable `next_action`. Read-only checks observing drift MUST exit `0` with `drifted: true`.
- **FR-002**: System MUST provide `sheba init` creating only minimal public project declarations (`<worktree>/sheba.toml`) and preserving any existing file byte-for-byte.
- **FR-003**: System MUST load and merge three configuration layers (`Global` -> `Machine-Local` -> `Project` -> `Machine-Local per-clone overrides` -> `Profile` -> `CLI args`, honoring `caller-wins` default and explicit `profile-wins`) with closed-schema validation, field-level provenance, portable `model_templates -> providers -> host compat` separation, and rejection (`exit 2`) of cross-layer privilege escalations in `<worktree>/sheba.toml` or plaintext keys in `host.toml`.
- **FR-004**: System MUST enforce per-item conjunctive visibility (`public`, `granted-projects` default for all machine-private items requiring a verified clone grant, `project-opt-in` disabled unless explicitly enabled) and endpoint locks across every item in the transitive dependency closure in a Phase 2 Final-State Authorization Gate evaluated on the final effective selection, final host `cwd`, normalized short/long arguments, and transitive dependencies (`exit 4` on missing private grant, `exit 2` on endpoint-lock violation).
- **FR-005**: System MUST provide `sheba grant` and `sheba grant --revoke` binding grants to a clone identifier, verified canonical Git `common-dir` identity, and worktree reverse `gitdir` back-pointer integrity (permitting registered linked worktrees while rejecting copied main clones, copied linked worktrees, and revoked grants with `exit 4` and actionable recovery guidance).
- **FR-006**: System MUST provide `sheba export-bin [--dry-run] [--json] [--prune]` checking all four reserved default names (`sheba-pi`, `sheba-codex`, `sheba-dsh`, `sheba-agy`) and all configured profile `shim_name`s for syntax and collisions before writing (`exit 2`, zero writes on conflict), making zero writes on `--dry-run`, generating zero-secret `v0.1` default (`sheba-pi`, `sheba-codex`) and profile launchers, recording SHA-256 digests in the shim manifest, preserving hand-edited/foreign files on marker or digest mismatch during refresh/`--prune` (`exit 4` unless explicitly overridden), and printing expanded copy-ready absolute paths.
- **FR-007**: System MUST provide `sheba _launch` executing in exact order: (1) recursion/PATH-loop guard + trusted native binary resolution, (2) standalone `--version`/`-V`/`--help`/`-h` probe passthrough with fixed minimal environment (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL=C`) and zero extra stdout (mixed args are NOT standalone probes), (3) subcommand & final-`cwd` inspection + two-phase config/grant resolution + fail-closed daemon rule, (4) transparent native-host handoff setting `PI_OFFLINE=1` for Pi, preserving caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`) and RPC/extension flags with zero extra stdout, stripping every unauthorized `host.toml` `granted-projects` private provider/MCP `env_var`, and supporting launch-time plugin enable and disable on both Pi and Codex.
- **FR-008**: System MUST select Codex launch isolation by **actual backend reuse**: for any reused, remote, or unverified-standalone Codex entrypoint (`app-server`, `app-server daemon`, `remote-control`, `exec-server`, any invocation with `--remote`, unknown subcommands, or bare `codex`/`exec`/`review` when standalone non-reused execution cannot be guaranteed), default `sheba-codex` / `public` launches (even when started from an authorized clone) MUST use a verified `public`-only discovery root and strip **all** `host.toml` `granted-projects` private provider/MCP `env_var`s, never passing `--profile` to `codex app-server`; bare `codex` (default, public, or private) without `--remote` MUST enforce verified standalone isolation (`--no-daemon` when supported by the pinned Codex version) to avoid attaching to a running shared background server; and any `granted-projects` profile targeting a reused/remote or unverified-standalone backend without active per-thread workspace gating MUST fail closed (`exit 4`) before `os.execve`.
- **FR-009**: System MUST enforce zero readable opens (`open() == 0`) on credential and session files (`auth.json`, keychains, `sessions/`) across all commands (bounded up to native host handoff in `_launch`), enforce owner match + `0600` on `host.toml` inside `0700` config dir (`exit 2`, redacted parse coords `local.line.X.column.Y`), and reject `..` escapes, symlinks, hardlinks, and non-regular files for all local data-file opens under authorized roots (including configs, state, native mixed configs, and read-only trust/managed-policy files, extracting only verdict & source from trust/policy files). Git directory identity and host executable resolution follow their own explicit verification contracts without exempting data-file reads.
- **FR-010**: System MUST enforce the native credential-reference projection guard (`$VAR` / `${VAR}` only) **before generating any diff (including read-only diffs for unverified targets), recording baselines, or writing** — failing closed (`exit 4`, zero diff output) whenever raw plaintext credentials appear in an adapter-declared native auth field. System MUST gate shared mutable native host file writes independently per `host@version x target` on BOTH version-level `L2` exclusive write-window proof + one real state-changing `L2` write test AND per-operation window verification + in-lock re-read (inputs, grants, affected `models.json`, target identity & whole-file digest, ledger; any change or lost window exits `4` with zero host writes). One target NEVER vouches for another. Shared multi-project or Git-tracked files MUST NEVER receive `granted-projects` private items even when the clone is granted and the target is write-admitted (precondition for both `create` and `update` below). Write-capable targets MUST enforce byte-preserving JSON span edits, multi-instance endpoint mismatch blocking (`exit 4`), ledger-only `claim`/`claim --accept-current`/`release` (all exiting `4` if `pending` exists), 4-boundary atomic staging + 3-rule `sheba recover` (Boundaries 1 & 4 preserve old/committed state as no-ops; Rule 3 conflict preserves disk, old `B`, AND `pending` with `exit 4`), zero `.bak.*` litter, and the normative 3-way `(B, C, D)` decision table:

  | # | Baseline `B` | Disk `C` | Desired `D` | State | `sync` / Command Verdict |
  | --- | --- | --- | --- | --- | --- |
  | 1 | `UNOWNED` | `MISSING` | `UNDECLARED` | `ignore` | Allow, zero writes |
  | 2 | `UNOWNED` | Exists | `UNDECLARED` | `unmanaged` | Allow, zero writes |
  | 3 | `UNOWNED` | `MISSING` | Declared | `create` | Writable (`D`) only if non-private (never `granted-projects` on shared/Git files), set `B = D` |
  | 4 | `UNOWNED` | Exists (`C == D`) | Declared | `needs_claim` (matched) | `sync` exits `4`; explicit `claim` sets `B = C` (`exit 0`) |
  | 5 | `UNOWNED` | Exists (`C != D`) | Declared | `needs_claim` (differs) | `sync` exits `4`; explicit `claim` sets `B = C` (`exit 0`), then replan |
  | 6 | Owned (`B`) | `C == B == D` | Declared | `noop` | Zero target & zero ledger writes (`exit 0`) |
  | 7 | Owned (`B`) | `C == B` | Declared (`D != B`) | `update` | Writable (`D`) only if non-private (never `granted-projects` on shared/Git files), advance `B = D` |
  | 8 | Owned (`B`) | `C != B` (incl. deleted) | Declared (`D == B`) | `drifted` | Read-only `check` exits `0` (`drifted: true`); `sync` preserves `C` & blocks siblings (`exit 4`); `--accept-current` exits `4` |
  | 9 | Owned (`B`) | `C == D != B` | Declared | `converged_unrecorded` | `sync` exits `4`; explicit `claim --accept-current` (when zero `pending`) updates ledger only to `B = C` (`exit 0`) |
  | 10 | Owned (`B`) | `C != B`, `C != D` | Declared (`D != B`) | `conflict` | Block group (`exit 4`), preserve `C` and old `B` |
  | 11 | Owned (`B`) | Exists or `MISSING` | `UNDECLARED` | `orphaned` | Preserve `C` (no delete), keep `B` until explicit `release` (`exit 0`) |

- **FR-011**: System MUST keep execution record statuses (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) strictly separate from capability states (`passed`/`failed`/`unmet`/`unverified`) and enforce deterministic semantic exit codes:

  | Exit Code | Observable Triggers |
  | --- | --- |
  | `0` | Success (including zero-config `check`/`doctor`, read-only drift with `drifted: true`, non-destructive `init`, `grant` / idempotent `grant --revoke`, `export-bin`, `claim`, `claim --accept-current` on `C == D != B` with zero `pending`, `release`, `sync` `noop` including non-TTY without `--yes` or admitted write, and `recover` Boundaries 1/4 no-op or Rule 1/2). |
  | `1` | Reserved for future `sheba check --ci` policy/drift/evidence failures. |
  | `2` | Invalid CLI args, invalid `--evidence -` JSON/types/unknown keys, closed-schema/unknown key, reserved env-var collision in `ProviderRoute.env_var`/`McpEnvBinding.env_var`, cross-layer privilege escalation, plaintext key in `host.toml`, broken explicit config path, insecure `host.toml`/config-dir permissions or owner, invalid/colliding `shim_name`, endpoint-lock violation, or shim recursion loop. |
  | `3` | Missing or unresolvable required host binding, profile, model/plugin/instance/resource ID, or required `env_var` reference. |
  | `4` | Visibility/grant denial (ungranted clone, copied main clone, copied linked worktree, revoked grant), shim marker/SHA-256 conflict, `needs_claim`, write drift/conflict, non-TTY `sync` with planned `create`/`update` writes without `--yes`, post-confirm or in-lock input/grant/`models.json` change during `sync` or `recover`, lock contention, unresolved `pending` (including `claim`/`release` blocked by `pending` and `recover` Rule 3 conflict), unsafe target syntax, plaintext credential in native auth leaf (pre-diff), private `granted-projects` write onto shared/Git file, multi-instance endpoint mismatch, unverified/lost write window, or `granted-projects` profile on ungated reused/remote/unverified-standalone Codex backend. |
  | `5` | Missing or incompatible native host binary/version required for launch. |
  | `6` | Filesystem/internal I/O failure or corrupt persisted state file (`v1/ledger.json` or `v1/shims.json`, distinct from lost ledger which invalidates prior claim and returns `needs_claim` `exit 4`). |

### Key Entities

- **SourceLayer, ProjectConfig, CloneOverride, ProvenanceField & EffectiveResolution**: Merged view of Global, Machine-Local, Project (`ProjectHostSelection`), Per-Clone Override, Profile (`ProfileConfig`), and CLI selections with per-field source provenance, visibility verdicts, and unauthorized private `env_var` scrub set.
- **ModelTemplate, ProviderRoute, ModelBinding, NativeCompat, PluginDeclaration, McpEnvBinding & HostInstance**: Portable model capability spec separated from provider routing (`protocol`, `auth_kind`, `base_url`, `allowed_origins`, `env_var`, `visibility`), closed per-host compatibility (`PiModelNativeCompat`, `CodexModelNativeCompat`), launch-time plugins, private MCP env metadata, and named host roots.
- **CloneGrant & WorktreeIdentity**: Machine-local authorization record binding a clone identifier, verified canonical Git `common-dir` identity, reverse `gitdir` integrity, and granted scopes.
- **ShimRecord & ShimManifest**: Managed wrapper executable metadata (`name`, `host`, optional `profile`, generated SHA-256 content digest, `sheba_bin`, management marker) tracked per `bin_dir` in `v1/shims.json`.
- **HostAdapterCapability & WriteTargetAdmission**: Pinned `host@version` capability record separating launch projection, subcommand/backend isolation matrix, plugin enable/disable, `config_observe`, and per-target write-window admission.
- **FieldBaseline, LedgerTarget & PendingIntent**: Per-target field ownership baseline (`B`), worktree and target physical file identity, and atomic pre/post digest metadata for 4-boundary + 3-rule recovery.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Starting from an unconfigured repository, a developer completes the Day-1 flow (`check`/`doctor` -> `init` -> `export-bin --dry-run` -> `export-bin` -> entry `check`) with zero manual native host-file edits, zero writes during read-only steps, and an expanded copy-ready absolute launcher path emitted for every exported shim.
- **SC-002**: 100% of unauthorized private-resource access scenarios — including ungranted clones, copied main clones, copied linked worktrees, revoked grants, explicit `--cwd`/`-C` requests for private items, and ungated `granted-projects` Codex profiles targeting reused/remote/unverified-standalone backends — fail closed with exit `4` and zero leaked private bindings (while purely `public` launches from ungranted directories continue to succeed).
- **SC-003**: 100% of `v0.1` commands perform zero readable opens on credential or session files (bounded up to native host handoff for launch commands), verified by dual-layer auditing with a verified positive control.
- **SC-004**: Sequential authorized clone A and unauthorized clone B sessions attached to the same started `sheba-codex app-server` instance (even when started from clone A) observe 0 private `host.toml` env vars and 0 private Sheba configs or resources.
- **SC-005**: Pinned isolated Pi and Codex environments each pass `L2` launch verification — independently observing the effective selected model/profile AND both plugin enable and disable outcomes — and dual-layer zero-secret-open auditing passes with positive controls. If a required host binary or tracer is absent, the run logs `BLOCKED` and keeps the capability `unverified`, meaning the `v0.1` release gate is **not met**; by contrast, an unverified shared native-file write target stays strictly read-only without blocking `v0.1` launch release.

## Assumptions

- Target users run Linux or macOS workstations without requiring `sudo`, installing Sheba offline as a standalone CLI tool.
- Native hosts (`Pi`, `Codex CLI`) are installed and authenticated independently by the user; Sheba does not install host packages or manage OAuth login flows.
- Single-user local workstation threat model applies (`v0.1`–`v0.4`); malicious same-UID concurrent adversaries, mount-namespace spoofing, extended OS ACL proofs, and power-loss durability proofs remain out of scope.
- Unified `skill`/`mcp`/`rule` projection, `dsh`/`agy` adapters, `import --dry-run`, `model set`, static `completion`, `MuxAdapter`, `ReviewBridge v1`, and `sheba.nvim` belong to `v0.2`–`v0.4` and are intentionally excluded from `001-v01-core-launch`.
