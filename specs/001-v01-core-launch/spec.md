# Feature Specification: Sheba v0.1 Core Configuration, Pi & Codex Launch, and T3 Code Shims

**Feature Branch**: `001-v01-core-launch`

**Created**: 2026-12-01

**Status**: Draft

**Input**: Authoritative v0.1 scope from [DESIGN.md](../../docs/DESIGN.md) and [ROADMAP.md](../../ROADMAP.md): 3-layer config & fail-closed visibility/grants, Day-1 read-only diagnostics (`check`/`doctor`) and minimal `init`, Pi & Codex launch-time management (models, profiles, plugin enable/disable), T3-Code-callable launcher export (`export-bin` + `_launch`), zero-secret-open boundaries, and independently capability-gated native-file sync (`claim`/`release`/`sync`/`recover`).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Zero-Config Inspection, Readiness & Minimal Scaffolding (Priority: P1)

A developer working in any local repository runs a read-only check before creating any Sheba configuration, sees what Pi or Codex configuration is on disk, whether host binaries and declared environment variables are ready, why runtime behavior might diverge across terminal and orchestrator entries, and receives one concrete next action. When ready to opt in, they initialize a minimal public project declaration without risking any existing file.

**Why this priority**: Gives immediate Day-1 value with zero setup cost and establishes the single read/error model shared by every downstream workflow.

**Independent Test**: Run `sheba check --json` (and `sheba doctor --json`) in a fresh repository with no Sheba config or state directory and verify accurate `Declared` (`null`), `On-Disk`, readiness, `Runtime Observed` (`unverified` unless `--evidence -` is supplied), one `next_action`, zero disk writes, and zero lock-file creation; then run `sheba init` once on an empty repo and once where `sheba.toml` already exists.

**Acceptance Scenarios**:

1. **Given** a repository with native Pi or Codex files and no Sheba configuration, **When** the developer runs `sheba check --json` or `sheba doctor --json`, **Then** the command exits `0`, performs zero disk writes, creates zero lock files, separates `Declared` (`null`), `On-Disk`, `Runtime Observed` (`unverified`), readiness checks, and provides one actionable `next_action`.
2. **Given** a redacted session-bound readout piped via `--evidence -`, **When** the developer runs `sheba check --evidence - --json`, **Then** `Runtime Observed` reflects the supplied session evidence without guessing from disk state.
3. **Given** a repository without a project declaration, **When** the developer runs `sheba init`, **Then** Sheba creates a minimal public `sheba.toml`; **When** `sheba init` is re-run where `sheba.toml` already exists, **Then** Sheba preserves the existing file byte-for-byte.

---

### User Story 2 - Three-Tier Config, Visibility Policies & Copy-Safe Clone Grants (Priority: P1)

A developer shares portable defaults, model templates, profiles, and public plugin selections in a Git-synced global config, keeps private endpoints, host binary paths, credential environment variable names, visibility rules, and per-clone overrides in a private machine-local config, and declares project-level defaults in each repository. Private providers and bindings stay invisible to ungranted repositories until explicitly authorized for a verified repository clone.

**Why this priority**: Enforces the core multi-repo security and configuration layering model that every launcher and sync command depends on.

**Independent Test**: Compose all three config layers with public, opt-in, and private (`granted-projects`) items; verify layer precedence and provenance, confirm privilege-escalation attempts in project config are rejected (`exit 2`), grant one repository, verify its registered linked worktree inherits the grant, and verify both a copied main clone and a copied linked worktree fail closed (`exit 4`) with clear recovery guidance.

**Acceptance Scenarios**:

1. **Given** Global defaults, Machine-Local defaults, Project `sheba.toml`, Machine-Local per-clone overrides, a selected Profile, and explicit CLI args, **When** Sheba resolves effective configuration, **Then** Phase 1 merges preferences in that exact order with field-level source provenance, and Phase 2 enforces visibility, grants, and endpoint locks on the final effective selection and final host `cwd`/args.
2. **Given** a machine-private provider or plugin whose `visibility` is omitted or set to `granted-projects`, **When** an ungranted repository references it (directly, via profile, or via CLI override), **Then** Sheba fails closed with exit `4` and zero credential-env forwarding.
3. **Given** an untrusted project `sheba.toml` declaring raw `base_url`, `env_var`, plaintext secrets, host binary paths, shell commands, or `..` path escapes, **When** Sheba loads the configuration, **Then** it fails closed with exit `2`.
4. **Given** a repository authorized via `sheba grant`, **When** the developer works in a registered Git linked worktree of that repository, **Then** the grant is recognized; **When** either the main clone OR a linked worktree is filesystem-copied (`cp -a`), **Then** both copies fail closed (`exit 4`) and the copied linked worktree reports that proper Git worktree registration is required before `sheba grant`.

---

### User Story 3 - T3 Code Exported Launchers & Safe Host Launch (Priority: P1)

A developer exports lightweight executable launchers for Pi and Codex (both default host shims and named profile shims), receives copy-ready absolute paths to paste into T3 Code, and launches unmodified native Pi and Codex binaries cleanly with resolved models, profiles, and launch-time plugin enable/disable — without leaking private bindings into reused multi-thread `codex app-server` processes or breaking T3 binary discovery probes.

**Why this priority**: Solves the primary daily T3 Code integration workflow safely at launch time without waiting on shared-file write-window proofs.

**Independent Test**: Run `sheba export-bin --dry-run` and `sheba export-bin`, verify copy-ready absolute paths, collision rejection, digest-protected refresh/`--prune`, minimal-env `--version`/`--help` passthrough from an ungranted directory, Pi `--mode rpc` + extension args + T3 session env preservation + zero extra stdout, launch-time plugin enable/disable for Pi and Codex, and sequential authorized/unauthorized clones entering the same `sheba-codex app-server` instance with private env scrubbing.

**Acceptance Scenarios**:

1. **Given** configured hosts and named profiles, **When** the developer runs `sheba export-bin`, **Then** Sheba checks all default (`sheba-pi`, `sheba-codex`) and profile shim names for collisions beforehand (`exit 2`, zero writes on conflict), exports marker-tagged zero-secret shims with recorded SHA-256 digests, and prints expanded absolute paths ready to paste into T3 Code.
2. **Given** a previously exported shim that a user later hand-edited or replaced with a foreign executable, **When** the developer runs `sheba export-bin` refresh or `--prune`, **Then** Sheba detects the SHA-256 digest mismatch, preserves the file untouched, and exits `4`.
3. **Given** T3 Code probing `<shim> --version` or `--help` from an ungranted directory, **When** the launcher runs, **Then** after recursion/binary validation it passes through immediately with a fixed minimal environment (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL=C`, zero ambient private credentials, zero extra stdout) before any config or grant check.
4. **Given** T3 Code launching Pi via a granted profile shim with `--mode rpc`, extension flags, and T3 session variables (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`), **When** `_launch` executes, **Then** it emits zero extra bytes to stdout, preserves the T3 session variables and RPC/extension flags, enables/disables declared plugins via verified launch mechanisms, scrubs any unauthorized `host.toml` private `env_var`s, and hands off via `execve`.
5. **Given** a parent environment containing a synthetic `host.toml` `granted-projects` private `env_var`, **When** a developer launches `sheba-codex app-server` and sequentially connects authorized clone A and unauthorized clone B to that same started instance, **Then** Sheba strips the unauthorized private `env_var`, restricts all Sheba-managed bindings and discoverable Sheba resources to `public`-only, and rejects launching a `granted-projects` profile shim (`codex-corp app-server`) with exit `4` when per-thread workspace gating is absent.

---

### User Story 4 - Zero-Secret-Open & Safe Local Filesystem Boundaries (Priority: P2)

A security-conscious developer uses every `v0.1` command on a shared/no-`sudo` workstation knowing that Sheba never opens native credential or session files prior to handing off to the native host, rejects insecure machine-config permissions, and refuses symlink/hardlink/path-escape tricks in untrusted repositories.

**Why this priority**: Protects user credentials and workstation integrity across all `v0.1` read, export, launch, and sync paths.

**Independent Test**: Execute `check`, `doctor`, `init`, `export-bin`, `_launch` (up to `execve`), and `sync` in an isolated environment with synthetic canary credential/session files under dual-layer tracing (process audit + OS syscall tracer with positive control), insecure `0644 host.toml`, symlinks, hardlinks, and `..` paths.

**Acceptance Scenarios**:

1. **Given** synthetic canary credential and session files (`auth.json`, `sessions/`), **When** any `v0.1` Sheba command runs (bounded up to successful `execve` for `_launch`), **Then** Sheba performs zero readable opens on those files and leaks zero canary values to stdout, stderr, JSON, or exported shims.
2. **Given** a machine-local `host.toml` with mode `0644` or parent config directory not `0700`, **When** any Sheba command reads machine-local config, **Then** it fails closed with exit `2` without revealing raw private URLs or secrets.
3. **Given** a symlink, hardlink (`st_nlink > 1`), non-regular file, or `..` traversal inside an untrusted repository target, **When** Sheba accesses that path, **Then** it refuses access cleanly and never follows the link outside the authorized root.

---

### User Story 5 - Capability-Gated Shared Native-File Sync & Recovery (Priority: P3)

When a developer also wants direct non-shim invocations to pick up a managed setting on disk, Sheba updates a shared mutable native host file ONLY if that exact `host@version x target` has verified write-window admission; otherwise it stays read-only with redacted diffs and native guidance. For write-admitted targets, Sheba prevents silent overwrites of hand-edits and recovers deterministically from mid-write crashes.

**Why this priority**: Keeps `v0.1` launch workflows unblocked while providing airtight drift protection and crash recovery wherever shared native writes are admitted.

**Independent Test**: Verify an unverified target stays read-only without blocking `v0.1`; for a write-admitted target, exercise all 11 `(B, C, D)` states, credential-reference projection guard, byte-preserving JSON span edits, multi-instance same-provider different-endpoint blocking, per-operation write-window + in-lock re-read aborts, ledger-only `claim`/`release` blocked by `pending`, inode-replacement invalidation, and 4-boundary crash + 3-rule `recover`.

**Acceptance Scenarios**:

1. **Given** a shared native host file whose `host@version x target` lacks positive exclusive write-window evidence, **When** the developer runs `sheba sync`, **Then** Sheba performs zero writes to that target and outputs redacted diff plus native command guidance (exit `4`).
2. **Given** a write-admitted target with existing unowned fields or drifted fields, **When** the developer runs `sheba sync`, **Then** unowned fields require explicit `sheba claim` (`needs_claim`, exit `4`), `noop` writes zero bytes, external drift preserves disk and blocks conflicting sibling writes (`exit 4`), and unexpected plaintext credentials in an auth leaf fail closed (`exit 4`) before diff or write.
3. **Given** an interrupted write at any of the 4 commit boundaries with a persisted `pending` record, **When** the developer runs `sheba claim` or `sheba release`, **Then** both refuse (`exit 4`) until `sheba recover` resolves `pending` via its 3 rules (pre-state clean, post-state commit, or fail-closed conflict preserving disk and old baseline).

### Edge Cases

- What happens when `sheba _launch` receives an explicit `--cwd` or `-C` targeting an ungranted repository while invoked from a granted directory? Phase 2 authorization evaluates the **final host `cwd`**, denying the launch (`exit 4`).
- What happens when `PATH` resolves a native host binary back to a Sheba-exported shim? The recursion guard (`SHEBA_SHIM_DEPTH` + realpath/`(st_dev, st_ino)` check against the export bin directory) halts immediately with exit `2`.
- What happens when `host.toml` has a syntax error? Parse errors report redacted coordinates (`local.line.X.column.Y`) with exit `2` and never echo raw private URLs or surrounding lines.
- What happens when a repository has two Pi instances sharing `.pi/settings.json` whose `models.json` bind the same provider name to different endpoints? Sheba preserves external `models.json` untouched and blocks the shared write (`exit 4`).
- What happens when a previously claimed target file is externally replaced with identical bytes on a new `(st_dev, st_ino)` (without an active `pending` intent), or the ledger is lost? Prior claim invalidates and the next `sync` returns `needs_claim` (`exit 4`) without overwriting disk.
- What happens when an OS tracer (`strace`) or target host binary (`pi` / `codex`) is unavailable in a test environment? The suite records `BLOCKED` and leaves the corresponding capability `unverified` (never silently `PASS`).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST provide read-only `sheba check [--json]` (and identical read-model alias `sheba doctor [--json]`) operating with zero disk writes and zero lock-file creation, separating `Declared`, `On-Disk` + zero-secret readiness, `Runtime Observed` (supporting `--evidence -`), host-managed policies, and one concrete `next_action`.
- **FR-002**: System MUST provide `sheba init` creating only minimal public project declarations (`<worktree>/sheba.toml`) and preserving any existing file untouched.
- **FR-003**: System MUST load and merge three configuration layers (`Global` -> `Machine-Local` -> `Project` -> `Machine-Local per-clone overrides` -> `Profile` -> `CLI args`) with closed-schema validation, field-level provenance, portable `model_templates -> providers -> host compat` separation, and rejection (`exit 2`) of cross-layer privilege escalations in `<worktree>/sheba.toml`.
- **FR-004**: System MUST enforce visibility (`public`, `granted-projects` default for all machine-private items, `project-opt-in`) and endpoint locks in a Phase 2 Final-State Authorization Gate evaluated on the final effective selection and final host `cwd`/arguments.
- **FR-005**: System MUST provide `sheba grant` and `sheba grant --revoke` binding grants to `clone-id`, verified canonical Git `common-dir` `(realpath, st_dev, st_ino)`, and worktree reverse `gitdir` back-pointer integrity (permitting registered linked worktrees while rejecting copied main clones and copied linked worktrees with `exit 4` and explicit recovery guidance).
- **FR-006**: System MUST provide `sheba export-bin [--dry-run] [--json] [--prune]` generating zero-secret default (`sheba-pi`, `sheba-codex`) and named profile launchers in `$XDG_DATA_HOME/sheba/bin`, checking all reserved/alias name collisions before writing (`exit 2`), recording generated SHA-256 digests in `$XDG_STATE_HOME/sheba/v1/shims.json`, preserving hand-edited/foreign files on digest mismatch (`exit 4`), and printing expanded copy-ready absolute paths.
- **FR-007**: System MUST provide `sheba _launch` executing in exact order: (1) recursion/PATH-loop guard + trusted native binary resolution, (2) standalone `--version`/`--help` probe passthrough with fixed minimal env (`PATH`, `HOME`, `TERM`, `TMPDIR`, `LC_ALL=C`) and zero extra stdout, (3) subcommand & final-`cwd` inspection + two-phase config/grant resolution + fail-closed daemon rule, (4) `os.execve` handoff preserving caller/T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`) and RPC/extension flags while stripping unauthorized `host.toml` `granted-projects` `env_var`s and supporting launch-time plugin enable/disable.
- **FR-008**: System MUST keep unscoped `sheba-codex app-server` strictly `public`-only across all Sheba-managed env bindings and discoverable Sheba resources, never pass unsupported `--profile` to `codex app-server`, and fail closed (`exit 4`) when a `granted-projects` profile targets `app-server` without active per-thread workspace gating.
- **FR-009**: System MUST enforce zero readable opens (`open() == 0`) on credential and session files (`auth.json`, keychains, `sessions/`) across all commands (bounded up to successful `execve` in `_launch`), enforce `uid == euid` + `0600` on `host.toml` inside `0700` `$XDG_CONFIG_HOME/sheba`, and reject `..` escapes, symlinks, hardlinks (`st_nlink > 1`), and non-regular files via safe relative directory handles.
- **FR-010**: System MUST gate shared mutable native host file writes independently per `host@version x target` on verified version-level + per-operation exclusive write windows and in-lock re-reads, implementing 3-way `(B, C, D)` drift protection, native credential-reference projection guard, byte-preserving JSON span editing, ledger-only `claim`/`claim --accept-current`/`release` (refusing unresolved `pending`), multi-instance endpoint mismatch blocking, atomic staging + `v1/ledger.json`, 3-rule `sheba recover`, and zero `.bak.*` litter.
- **FR-011**: System MUST use deterministic semantic exit codes `0`, `1` (reserved), `2`, `3`, `4`, `5`, `6` and keep execution record statuses (`PASS`/`FAIL`/`BLOCKED`/`NOT RUN`) strictly separate from capability evidence states (`passed`/`failed`/`unmet`/`unverified`).

### Key Entities

- **ConfigLayer & EffectiveConfig**: Merged view of Global, Machine-Local, Project, Per-Clone Override, Profile, and CLI selections with per-field source provenance and visibility verdicts.
- **ModelTemplate, ProviderRoute & HostCompat**: Portable model capability spec separated from machine/global provider routing (`protocol`, `auth_kind`, `base_url`, `env_var`, `visibility`) and per-host native compatibility overrides.
- **CloneGrant**: Machine-local authorization record binding `clone-id`, verified Git `common-dir` `(realpath, st_dev, st_ino)`, and granted scopes/resources.
- **ExportedShim & ShimManifest**: Managed wrapper executable metadata (`shim_name`, `host`, optional `profile`, generated SHA-256 content digest, marker header) tracked in `v1/shims.json`.
- **HostAdapterCapability**: Pinned `host@version` capability record separating launch projection, subcommand support matrix, plugin toggle, config observation, and per-target write-window proof.
- **LedgerEntry & PendingIntent**: Per-target field ownership baseline (`B`), worktree/target `(st_dev, st_ino)` identity, and atomic pre/post digest metadata for 3-rule recovery in `v1/ledger.json`.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A developer can run zero-config `sheba check`, scaffold `sheba init`, export T3-ready absolute launcher paths with `sheba export-bin`, and verify entry status in under 2 minutes with zero manual host-file patching.
- **SC-002**: 100% of unauthorized private-resource access scenarios — including ungranted clones, copied main clones, copied linked worktrees, explicit `--cwd`/`-C` escape, and ungated `granted-projects` `codex app-server` profiles — fail closed with exit `4` and zero leaked private bindings.
- **SC-003**: 100% of `v0.1` CLI invocations (up to successful `execve` in `_launch`) record zero readable open syscalls on canary credential and session files under dual-layer auditing with a verified positive control.
- **SC-004**: Sequential authorized clone A and unauthorized clone B sessions attached to the same started `sheba-codex app-server` instance observe 0 private `host.toml` env vars and 0 private Sheba configs/resources.
- **SC-005**: Every `v0.1` release-gate capability is independently verified on isolated pinned Pi and Codex environments (or explicitly marked `BLOCKED`/`unverified` if a binary is absent), and no unverified shared-file write target blocks `v0.1` launch delivery.

## Assumptions

- Target users run Linux or macOS workstations without requiring `sudo`, using `uv` and Python 3.12+ for standalone CLI installation.
- Native hosts (`Pi`, `Codex CLI`) are installed and authenticated independently by the user; Sheba does not install host packages or manage OAuth login flows.
- Single-user local workstation threat model applies (`v0.1`–`v0.4`); malicious same-UID concurrent adversaries, mount-namespace spoofing, extended OS ACL proofs, and power-loss `fsync` proofs remain out of scope.
- Unified `skill`/`mcp`/`rule` projection, `dsh`/`agy` adapters, `import --dry-run`, `model set`, static `completion`, `MuxAdapter`, `ReviewBridge v1`, and `sheba.nvim` belong to `v0.2`–`v0.4` and are intentionally excluded from `001-v01-core-launch`.
