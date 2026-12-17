# Data Model: Sheba v0.3 Multiplexer Bridge & Neovim ReviewBridge

**Feature**: `003-v03-mux-review` | **Date**: 2026-12-10 | **Spec**: [spec.md](spec.md)

The `v0.3` types in `src/sheba/types.py`, `src/sheba/mux/base.py`, and `src/sheba/review/protocol.py` use frozen Python 3.12 dataclasses and `StrEnum`s, preserving compatibility with `schema_version = 1` across `v0.1` and `v0.2`. The parent and isolated `_exec` helper share four named-tuple records in `src/sheba/mux/exec_helper.py` for their version 1 wire protocol.

---

## 1. Closed Enumerations & Validation Patterns

### 1.1 Multiplexer Vocabularies

| Type | Values | Notes |
| --- | --- | --- |
| `MuxBackendId(StrEnum)` | `"rex"`, `"tmux"`, `"zellij"` | `"rex"` & `"tmux"` are first-class `v0.3` backends; `"zellij"` is a reserved compliance slot failing closed `exit 5` when selected. (`"wezterm"` is excluded.) |
| `MuxSplitDirection(StrEnum)` | `"right"`, `"left"`, `"above"`, `"below"` | Backend-neutral split directions mapped inside each adapter (`rex --split=<dir>`; `tmux split-window -h/-v [-b]`). |
| `MuxTargetMode(StrEnum)` | `"pane"`, `"window"` | Used by `sheba mux open` / `sheba mux run` (`--split` implies `"pane"`, `--window` implies `"window"`). |
| `MuxSelectionSource(StrEnum)` | `"cli"`, `"machine_config"`, `"active_context"`, `"default"` | Reported in `MuxStatus.selection_source` for provenance transparency. |
| `VisibleRunStatus(StrEnum)` | `"exited"`, `"signaled"`, `"spawn_failed"`, `"closed_externally"`, `"server_disconnected"`, `"indeterminate"` | Closed outcome taxonomy for `VisibleRunOutcome`. |

### 1.2 ReviewBridge v1 Vocabularies

| Type | Values | Notes |
| --- | --- | --- |
| `ReviewHookMode(StrEnum)` | `"lua_module"`, `"ex_command"`, `"argv_template"` | Mutually exclusive invocation modes in `host.toml [review_plugin]`. |
| `ReviewTargetMode(StrEnum)` | `"pane"`, `"window"`, `"direct"` | Default when omitted in both `host.toml` and CLI: `"direct"`. |
| `ReviewDiffMode(StrEnum)` | `"working_tree"`, `"range"`, `"paths"` | Default when `sheba review` is invoked with no range or paths: `"working_tree"`. |
| `ReviewSide(StrEnum)` | `"old"`, `"new"` | Closed diff-side enum for annotations and reviewer comments. |
| `ReviewSeverity(StrEnum)` | `"info"`, `"warning"`, `"error"` | Closed severity enum for `ReviewAnnotation`. |
| `ReviewResultStatus(StrEnum)` | `"submitted"`, `"cancelled"` | Closed top-level status enum for `ReviewResult v1`. |
| `ReviewCommentAction(StrEnum)` | `"comment"`, `"request_change"`, `"approve"`, `"question"` | Closed action enum for `ReviewComment`. |

### 1.3 Canonical Regexes & Bounds

| Constant | Pattern / Bound | Purpose |
| --- | --- | --- |
| `REVIEW_MODULE_RE` | `^[A-Za-z0-9_.-]+$` (length 1–128, no leading/trailing `.` or `..`) | Validates `SHEBA_REVIEW_MODULE` / `[review_plugin].module`. |
| `REVIEW_CMD_RE` | `^[A-Z][A-Za-z0-9_]*$` (length 1–64) | Validates `SHEBA_REVIEW_CMD` / `[review_plugin].command`. |
| `BARE_EXEC_NAME_RE` | `^[A-Za-z0-9._+-]{1,128}$` (excluding `.` and `..`) | Checks the syntax of a bare executable name. The [configuration contract, §3](contracts/config-schema.md) also restricts executable basenames. |
| `REVIEW_SESSION_ID_RE` | `^rev_[0-9a-f]{24,32}$` | Unambiguous owner-generated session identifier (cryptographically random hex suffix, safe single filename stem). |
| `MUX_SESSION_NAME_RE` | Non-empty printable UTF-8, length `1–128`, zero control chars, zero NUL, not starting with `-`, zero credential/secret patterns (`contains_secret_pattern` / `contains_secret_component`, rejecting credential-shaped values while preserving legitimate Git object IDs) | Validates configured `[mux.rex].session` / `[mux.tmux].session` and `--title`. |
| `TMUX_SOCKET_NAME_RE` | `^[A-Za-z0-9._-]{1,64}$` (not `.` or `..`) | Validates `[mux.tmux].socket_name` (`-L`). |
| `REX_TIMEOUT_RANGE` | Strict integer (`type(v) is int`), `1 <= timeout_seconds <= 300` (default `10`) | Bounded per-RPC / startup timeout for `rex` control-plane calls (never caps streaming `rex wait`). |
| `SPLIT_SIZE_RANGE` | Strict integer (`type(v) is int`), `10 <= size <= 90` (default `50`) | Bounded split percentage for `--size`. |
| `AF_UNIX_PATH_MAX_SAFE` | `<= 100` UTF-8/FS bytes | Safe `sun_path` limit across Linux (108) and macOS (104) verified on BOTH primary and fallback `_exec` control socket paths. |
| `MAX_REVIEW_ANNOTATIONS` | `<= 1000` items; file/stdin bounded by `safeio.MAX_DATA_FILE_BYTES` (4 MiB) | Prevents unbounded memory consumption on untrusted input. |
| `MAX_REVIEW_COMMENTS` | `<= 1000` items; result file bounded by `safeio.MAX_DATA_FILE_BYTES` (4 MiB) | Bounded safe-open read on `ReviewResult v1`. |

*(Every integer field in config, `_exec` messages, `ReviewRequest v1`, and `ReviewResult v1` enforces `type(v) is int`, rejecting JSON booleans `true`/`false`.)*

---

## 2. Configuration Entities (`host.toml` Extensions)

Added as optional fields on `MachineConfig` in `src/sheba/types.py` (`mux: MuxConfig | None = None`, `review_plugin: ReviewPluginConfig | None = None`). Strictly forbidden in `global/config.toml` and `<worktree>/sheba.toml` (`exit 2`).

### 2.1 `RexBackendConfig`
- `binary: str | None = None` — Absolute path to `rex` executable (`path.startswith("/")`, no `//`, no interpolation/control chars).
- `socket: str | None = None` — Machine-local private Unix socket path. Accepts canonical absolute path (`/abs/path.sock`) or `unix:///abs/path.sock` (normalized to canonical absolute filesystem path). Rejects remote addresses (`http://`, `https://`, `tcp://`, `host:port`, bare host labels, `unix:/single-slash`, relative paths, `..`, symlinks, protected segments) with `exit 2`.
- `session: str | None = None` — Default Rex session ID or label (matching `MUX_SESSION_NAME_RE`, including zero secret/credential patterns).
- `timeout_seconds: int = 10` — Per-RPC & startup handshake timeout (`type(v) is int`, `1..300`; does not cap long-running `rex wait`).

### 2.2 `TmuxBackendConfig`
- `binary: str | None = None` — Absolute path to `tmux` executable.
- `socket: str | None = None` — Canonical absolute private Unix socket path (`tmux -S`). Mutually exclusive with `socket_name` (`exit 2` if both set).
- `socket_name: str | None = None` — Private server name (`tmux -L`, matching `TMUX_SOCKET_NAME_RE`). Mutually exclusive with `socket`.
- `session: str | None = None` — Default tmux session name or `$id` (matching `MUX_SESSION_NAME_RE`, including zero secret/credential patterns).

### 2.3 `MuxConfig` (`[mux]`)
- `backend: MuxBackendId | None = None` — Explicit machine default backend (`"rex"`, `"tmux"`, or `"zellij"`).
- `editor_binary: str | None = None` — Absolute path to host-local Neovim executable used by `sheba mux open` (completely independent of `[review_plugin].nvim_binary`; falls back to `nvim` in caller `PATH`), and also used as fallback for `sheba review` when `[review_plugin].nvim_binary` is unset.
- `rex: RexBackendConfig = RexBackendConfig()`
- `tmux: TmuxBackendConfig = TmuxBackendConfig()`

### 2.4 `ReviewPluginConfig` (`[review_plugin]`)
- `mode: ReviewHookMode` — Exactly one of `"lua_module"`, `"ex_command"`, or `"argv_template"`. When omitted in TOML, defaults to `"lua_module"` **only** if `module` is explicitly provided (and neither `command` nor `argv_template` is set); otherwise fails closed `exit 2`.
- `module: str | None = None` — Required iff `mode == "lua_module"` (`REVIEW_MODULE_RE`); forbidden in other modes (`exit 2`).
- `command: str | None = None` — Required iff `mode == "ex_command"` (`REVIEW_CMD_RE`); forbidden in other modes (`exit 2`).
- `argv_template: tuple[str, ...] = ()` — Required iff `mode == "argv_template"`; forbidden in other modes (`exit 2`). Must satisfy `len >= 2`:
  - `argv_template[0]` MUST be a canonical absolute POSIX path or a bare name matching `BARE_EXEC_NAME_RE`. It MUST NOT contain braces or whitespace. Both forms must satisfy the [executable basename restrictions in §3](contracts/config-schema.md), including the full-name check for versioned Python interpreters. Bare names are resolved strictly via the authorized caller `PATH` before launch (`exit 5` if missing/non-executable) and executed via direct `execve`/`posix_spawn`.
  - `{request_path}` MUST appear at least once at index `>= 1`, ONLY as an exact standalone element (`token == "{request_path}"`), and MUST NOT immediately follow known code/command-execution flags (`-c`, `--cmd`, `-e`, `--eval`, `-l`, `-S`, `--source`, or `+...`). Partial interpolation or unknown `{...}` placeholders fail closed `exit 2`. Under FR-007, the owner-configured wrapper binary in `0600 host.toml` is responsible for treating `{request_path}` strictly as an inert filesystem data path.
- `nvim_binary: str | None = None` — Optional absolute path overriding `[mux].editor_binary` / caller `PATH` `nvim`; forbidden when `mode == "argv_template"` (`exit 2`).
- `target_mode: ReviewTargetMode = ReviewTargetMode.DIRECT` — Default launch target when `--target` is omitted.

---

## 3. Multiplexer Runtime Entities (`src/sheba/mux/base.py`)

### 3.1 `MuxCapabilities`
- `wait_exit_code: bool` — Can await child completion and return exact exit status (`rex`: `True`, `tmux`: `True` via `_exec`, `zellij`: `False` in `v0.3` slot).
- `structured_capture: bool` — Backend provides native structured JSON metadata API (`rex`: `True`, `tmux`: `False`, `zellij`: `False` in `v0.3` slot).
- `remote_server: bool` — Backend natively supports cross-device client attachment over SSH/Tailscale (`rex`: `True`, `tmux`: `False`, `zellij`: `False` in `v0.3` slot).

### 3.2 `PaneId`
- `backend: MuxBackendId`
- `server_instance: str` — Exact internal server identity (`rex`: server `instance_id` UUID; `tmux`: `<canonical_socket_path>:<server_pid>`; mock: deterministic test ID). Retained verbatim in memory for strict scope checks (`focus`, `close`, `wait`), and serialized for public JSON/text output via `redact_server_instance(backend, server_instance)` (which for `tmux` splits at the rightmost `":"` and redacts the socket path via `safeio.redact_secret_path` **BEFORE** re-appending `:<pid>` so a 40-hex or credential-shaped socket basename becomes `<redacted>:<pid>` rather than bypassing full-component matching, and applies `safeio.redact_secret_path` + `safeio.redact_secret_label` for non-tmux identities) identically across top-level `MuxStatus.server_instance` and nested `PaneId.server_instance` in `mux status`, `mux open`, `mux run`, and detached `sheba review`.
- `session: str` — Native session ID (`rex`: `session:<uuid>`; `tmux`: `$<n>`).
- `native_id: str` — Native pane/block ID (`rex`: `block:<uuid>`; `tmux`: `%<n>`).
- `window_id: str | None = None` — Optional owning native window ID (`rex`: `window:<uuid>`; `tmux`: `@<n>`).
- Canonical JSON dict: `{"backend": ..., "server_instance": ..., "session": ..., "native_id": ..., "window_id": ...}`.

### 3.3 `MuxVersionInfo`
- `cli_version: str | None` — Observed CLI version string (e.g., `"1.0.1"`, `"3.5a"`).
- `cli_api_revision: int | None = None` — `rex` CLI API revision (`31`), `None` for `tmux`.
- `server_version: str | None = None` — Live server version string (observed separately from CLI on `rex`; `#{version}` on `tmux`).
- `server_api_revision: int | None = None` — `rex` live server API revision (`31`).

### 3.4 `MuxSessionSummary` & `MuxPaneSummary` (Metadata-Only, Zero Scrollback)
- `MuxSessionSummary`: `session_id: str`, `label: str | None` (redacted via `safeio.redact_secret_label` before JSON/text output), `window_count: int`, `pane_count: int`.
- `MuxPaneSummary`: `pane_id: PaneId` (with `pane_id.server_instance` redacted at serialization boundaries while keeping exact internal `PaneId` for scope checks), `title: str | None` (redacted via `safeio.redact_secret_label` before JSON/text output), `cwd: str | None` (redacted via `safeio.redact_secret_path`), `focused: bool | None`.

### 3.5 `MuxStatus`
- `backend: MuxBackendId`
- `selection_source: MuxSelectionSource`
- `available: bool` — `True` iff binary resolved, local server reachable, and transport verified.
- `capabilities: MuxCapabilities`
- `versions: MuxVersionInfo`
- `server_instance: str | None` (redacted via `redact_server_instance(backend, server_instance)` — redacting `tmux` socket path **before** appending `:<pid>` — before JSON/text output)
- `socket_path: str | None` (redacted via `safeio.redact_secret_path` before JSON/text output)
- `transport_verified: bool` — `True` when local Unix socket + owner/peer-credentials verified.
- `sessions: tuple[MuxSessionSummary, ...]`
- `panes: tuple[MuxPaneSummary, ...]`
- `tailscale_state: str | None = None` — Read-only status summary string already returned inside `rex server status --json` (e.g., `"disabled"`), never mutated and never reading Tailscale credential/state files.
- `next_action: str | None = None`

### 3.6 `VisibleRunOutcome`
- `status: VisibleRunStatus`
- `pane_id: PaneId | None` — Scoped pane handle created for the run (`None` if creation failed before pane allocation).
- `exit_code: int | None = None` — Exact non-negative integer (`type is int`) iff `status == VisibleRunStatus.EXITED`.
- `signal: int | str | None = None` — Signal number/name iff `status == VisibleRunStatus.SIGNALED`.
- `error_code: str | None = None` — Machine-readable reason (`"spawn_failed"`, `"server_disconnected"`, `"closed_externally"`, `"indeterminate"`, etc.).
- `error_errno: int | None = None` — POSIX `errno` on `spawn_failed` when observed.
- `cli_exit_code: ExitCode` — Derived deterministically:
  - `EXITED` or `SIGNALED` → `ExitCode.SUCCESS` (`0`)
  - `SPAWN_FAILED` → `ExitCode.HOST_UNAVAILABLE` (`5`)
  - `CLOSED_EXTERNALLY`, `SERVER_DISCONNECTED`, `INDETERMINATE` → `ExitCode.IO_OR_CORRUPT_STATE` (`6`)

### 3.7 `ExecHello`, `ExecEnvelope`, `ExecStartupReply` & `ExecCompletionRecord` (Internal `_exec` Protocol, Backend-Neutral)
- `ExecHello` (sent `_exec` → parent BEFORE parent transmits `ExecEnvelope`):
  - Closed keys: `{"schema_version", "invocation_id", "executable", "package_root"}`
  - Parent rejects connection immediately without sending `ExecEnvelope` (raising `StateIOError(..., code="exec_provenance_mismatch")`, `exit 6`) unless peer UID == `euid`, `invocation_id` matches, `package_root == expected_pkg_root`, and `executable == expected_abs_py`.
- `ExecEnvelope` (sent parent → `_exec` over peer-UID-checked one-shot `0600` Unix socket inside a verified `0700` owner-only directory):
  - `schema_version: Literal[1]` (`type is int`)
  - `invocation_id: str` (`^[0-9a-f]{32}$`)
  - `cwd: str` (verified canonical absolute directory)
  - `cwd_dev: int` (`type is int` — kernel `st_dev` pinned at authorization time)
  - `cwd_ino: int` (`type is int` — kernel `st_ino` pinned at authorization time; `_exec` enters via `O_DIRECTORY | O_NOFOLLOW` + `fstat` match + `fchdir`)
  - `argv: tuple[str, ...]` (non-empty literal `argv` with bare `argv[0]` already normalized to an absolute path in caller `PATH` relative to caller `os.getcwd()`)
  - `env: dict[str, str]` (caller-filtered environment via shared `build_child_launch_env()`, already scrubbed of unauthorized `granted-projects` `env_var`s, plus non-secret launch vars such as `SHEBA_REVIEW_*`)
  - `scrub_env_names: tuple[str, ...]` (names only — zero values — removed LAST after overlaying allowed pane-owned terminal context)
  - `mode: Literal["detached_supervised", "wait_supervised"]`
  - `status_dir: str | None` (`0700` exec dir, iff `mode == "wait_supervised"`)
  - `status_basename: str | None` (`^exec_[0-9a-f]{32}\.status\.json$`, iff `mode == "wait_supervised"`)
  - `notify_completion: bool` (strict JSON boolean, false for detached and native-wait modes. True makes the helper release the socket and PTY together via process exit so tmux can use EOF as a completion notification).
- `ExecStartupReply` (sent `_exec` → parent over the authenticated startup socket — **raw `EOF`, unverified `Popen`, and `comm`-only rename are NEVER accepted as spawn success!**):
  - `{"schema_version": 1, "invocation_id": ..., "status": "spawned", "child_pid": <int > 0>}` → completed `execve` is kernel-proven (`os.posix_spawn` atomic kernel syscall on macOS; on Linux, `PTRACE_TRACEME` + `PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL` observing `PTRACE_EVENT_EXEC` at `fs/exec.c:1723`, followed immediately by `PTRACE_DETACH`).
  - `{"schema_version": 1, "invocation_id": ..., "status": "spawn_failed", "errno": <int|null>, "reason": <str>}` → `cwd` identity check, `fchdir`, or pre-point-of-no-return `execve` `OSError` failed (`exit 5`).
  - `{"schema_version": 1, "invocation_id": ..., "status": "indeterminate", "reason": "exec_not_completed" | "exec_proof_unavailable"}` → forked child died before `execve`, failed after `begin_new_exec()` rename (`SIGSEGV`/`SIGKILL` before `PTRACE_EVENT_EXEC`), or Linux ptrace proof was unavailable (`EPERM`/`ENOSYS`) (`exit 6`).
  - Unexpected `EOF` (e.g., `_exec` killed before replying or lost post-detach acknowledgement), malformed reply, or startup deadline expiry → inspected against original server/pane state → `SERVER_DISCONNECTED`, `CLOSED_EXTERNALLY`, or `INDETERMINATE` (`exit 6`).
- For both backends in `wait_supervised` mode, the parent acknowledges a verified, on-time `spawned` reply with byte `0x01` on the startup connection. The helper requires this byte before publishing a record. The parent retains the connection throughout both wait paths.
- `ExecCompletionRecord` (atomically written `0600` by `_exec` in `wait_supervised` mode for BOTH `rex` and `tmux`):
  - Closed keys: `{"schema_version", "invocation_id", "outcome", "exit_code", "signal"}`
  - `schema_version`: strict int `1`; `outcome` in `{"exited", "signaled"}`; `exit_code`: strict int `0..255` iff `"exited"` else `None`; `signal`: strict int `> 0` iff `"signaled"` else `None`.

### 3.8 tmux Completion Notification

Both backends require a publication receipt from the authenticated helper. After it publishes
the record without overwriting an existing name, the helper sends the file's device and inode
as two unsigned 64-bit integers in network byte order. The parent verifies the receipt against
the file it reads. A same-name collision cannot supply a result or authorize removal.

Before cleanup the parent shuts down its write end and reads any queued receipt without
waiting. If the parent has already left or the receipt cannot be sent, the helper cleans up
its own publication. Both sides take a nonblocking exclusive lock on that inode and recheck
the name before removal. The target cannot inherit the connection across `execve`.

For awaited tmux launches, `ExecEnvelope.notify_completion` makes EOF a notification to verify
the original tmux server and read the invocation-bound record. A bounded pane monitor handles
missing notification and external closure. Rex continues to use native streaming wait. See
[the tmux adapter contract](contracts/mux-adapter-contract.md#42-tmuxadapter-srcshebamuxtmuxpy).

---

## 4. ReviewBridge v1 Entities (`src/sheba/review/protocol.py`)

### 4.1 `ReviewDiffSpec`
- Closed keys: `{"mode", "base_ref", "head_ref", "paths"}`
- `mode: ReviewDiffMode` (`"working_tree"` | `"range"` | `"paths"`)
- `base_ref: str | None` — Non-empty verified commit-ish ref/SHA iff `mode == "range"`, else `None`.
- `head_ref: str | None` — Non-empty verified commit-ish ref/SHA iff `mode == "range"`, else `None`.
- `paths: tuple[str, ...]` — Tuple of **unique** normalized worktree-relative POSIX paths (zero leading `/`, zero `..`, zero NUL/control chars, zero protected segments; duplicate paths rejected with `exit 2`):
  - MUST be empty `()` when `mode == "working_tree"`.
  - MAY be empty `()` or non-empty (optional path filter) when `mode == "range"`.
  - MUST be non-empty (`len >= 1`) when `mode == "paths"`.

### 4.2 `ReviewFocus`
- Closed keys: `{"path", "line", "col"}`
- `path: str` — Worktree-relative POSIX path (zero `..`, zero protected segments, zero secret-pattern components).
- `line: int` (`type is int`, `>= 1`, defaults to `1` when omitted on CLI `--focus path`)
- `col: int` (`type is int`, `>= 1`, defaults to `1` when omitted on CLI `--focus path` or `--focus path:line`).

### 4.3 `ReviewAnnotation`
- Closed keys: `{"id", "path", "start_line", "end_line", "side", "severity", "title", "body", "suggestion"}`
- `id: str` — Non-empty identifier, unique across `annotations` within a request, zero control chars / secret patterns.
- `path: str` — Worktree-relative POSIX path (zero `..`, zero protected segments, zero secret-pattern components).
- `start_line: int` (`type is int`, `>= 1`), `end_line: int` (`type is int`, `>= start_line`).
- `side: ReviewSide` (`"old"` | `"new"`).
- `severity: ReviewSeverity` (`"info"` | `"warning"` | `"error"`).
- `title: str` (non-empty, zero secret patterns).
- `body: str` (non-empty, zero secret patterns).
- `suggestion: str | None` (string or `None`, zero secret patterns).
- *(Standalone `--annotations FILE|-` root JSON shape: a JSON array `[ReviewAnnotation, ...]` with length `0..1000` and raw byte size `<= 4 MiB`.)*

### 4.4 `ReviewRequest` (Wire `ReviewRequest v1`)
- Closed keys: `{"schema_version", "session_id", "repo_root", "worktree_path", "diff", "focus", "annotations", "result_path"}`
- `schema_version: Literal[1] = 1` (`type is int`)
- `session_id: str` (`REVIEW_SESSION_ID_RE`)
- `repo_root: str` (canonical absolute path of main repository root / common-dir parent; verified non-protected and zero secret-pattern components)
- `worktree_path: str` (canonical absolute path of target Git worktree root; verified non-protected and zero secret-pattern components)
- `diff: ReviewDiffSpec` (every `diff.paths` entry also verified free of secret-pattern components; Git commit SHAs in `base_ref`/`head_ref` use field-aware checks so legitimate 40/64-hex Git object IDs are accepted)
- `focus: ReviewFocus | None`
- `annotations: tuple[ReviewAnnotation, ...]`
- `result_path: str` (exact absolute path `<verified_reviews_dir>/<session_id>.result.json`; both derived `request_path` and `result_path` — alongside `repo_root` and `worktree_path` — MUST pass `safeio.reject_secret_persisted_paths(...)` before publication, failing closed with `exit 2` and zero writes if any runtime/worktree path component is credential-shaped)

### 4.5 `ReviewComment`
- Closed keys: `{"path", "start_line", "end_line", "side", "body", "action"}`
- `path: str` — Worktree-relative POSIX path (zero leading `/`, zero `..`, zero NUL/control chars, zero protected segments; validated to remain strictly within `worktree_path`).
- `start_line: int` (`type is int`, `>= 1`), `end_line: int` (`type is int`, `>= start_line`).
- `side: ReviewSide` (`"old"` | `"new"`).
- `body: str` (non-empty string, zero secret patterns).
- `action: ReviewCommentAction` (`"comment"` | `"request_change"` | `"approve"` | `"question"`).

### 4.6 `ReviewResult` (Wire `ReviewResult v1`)
- Closed keys: `{"schema_version", "session_id", "status", "reason", "summary", "comments"}`
- `schema_version: Literal[1] = 1` (`type is int`)
- `session_id: str` (MUST equal the launched `ReviewRequest.session_id`)
- `status: ReviewResultStatus` (`"submitted"` | `"cancelled"`)
- `reason: str | None` (MUST be `None` when `status == "submitted"`; `None` or any `str` with zero secret patterns when `status == "cancelled"`, matching FR-008; synthesized as `"closed_without_result"` on clean host-editor `exit 0` with genuinely absent `result_path`)
- `summary: str | None` (`None` or string with zero secret patterns)
- `comments: tuple[ReviewComment, ...]`

---

## 5. Lifecycle State Transitions

### 5.1 Unified `_exec` Startup & Awaited Run (`MuxAdapter.run_visible(wait=True)`)

```text
[Preflight: copy-safe cwd/worktree auth + pin (cwd_dev, cwd_ino) + build_child_launch_env()]
        │
        ▼
[Bind 0600 one-shot Unix socket inside 0700 dir (<=100B)] ──► [Spawn mux pane/block running trusted abs_py -B -I ... _exec]
                                                      │
        ┌─────────────────────────────────────────────┼────────────────────────────────────────────┐
        ▼ (single startup deadline:                   ▼ (ExecHello provenance mismatch)            ▼ (timeout / unexpected EOF / lost ack / mux error)
           peer-UID + id + provenance OK)             [Close socket (no envelope!), cleanup        [Check original server; cleanup owned pane/block
[Deliver ExecEnvelope -> fchdir(cwd_dev,cwd_ino)       owned pane/block on original server ->       on original server -> SERVER_DISCONNECTED (if
 -> completed-exec proof (macOS posix_spawn /          ALWAYS propagate StateIOError                server gone/replaced) OR INDETERMINATE (6)
    Linux PTRACE_EVENT_EXEC + DETACH)]                 code="exec_provenance_mismatch" (6),         (NEVER infer CLOSED_EXTERNALLY from pane absence
  ├─ OSError -> {"status": "spawn_failed"} ->          empty stdout + redacted stderr!]             without positive external-close evidence!)]
  │    cleanup -> SPAWN_FAILED (exit 5)
  ├─ pre-exec child death OR post-rename ELF failure ("indeterminate") OR helper death (EOF) -> cleanup -> SERVER_DISCONNECTED / INDETERMINATE (6)
  └─ {"status": "spawned", "child_pid": N} -> COMPLETED EXECVE PROVEN!
       │
       ├──► detached (wait=False): return scoped PaneId (exit 0); _exec waits & exits cleanly with child
       │
       └──► awaited (wait=True): _exec waits, publishes a 0600 ExecCompletionRecord and sends its identity, then:
             ┌──────────────────────────────────┴──────────────────────────────────┐
             ▼ rex                                                                  ▼ tmux
       [rex wait --json (timeout=None)]                                  [Read receipt and EOF (0.25s tick: server, live pane)]
             │                                                                     │ (EOF, reset or pane loss)
             ▼                                                                     ▼
       [FIRST re-verify original instance_id!]                           [FIRST re-verify original #{pid}+#{socket_path}!]
         ├─ mismatch/gone -> suppress close -> SERVER_DISCONNECTED (6)     ├─ mismatch/gone -> SERVER_DISCONNECTED (6)
         ├─ rc=4 empty -> SERVER_DISCONNECTED (6)                          └─ match -> safeio non-blocking read ExecCompletionRecord:
         ├─ block_id==expected (no exit_code) / rc=3 absent -> CLOSED (6)        ├─ receipt + valid record -> EXITED/SIGNALED (0)
         ├─ exit_code == -1 (helper died) -> ALWAYS INDETERMINATE (6)            ├─ no receipt or file + pane absent -> CLOSED_EXTERNALLY (6)
         └─ exit_code >= 0 + block inspect match + ExecCompletionRecord:         └─ ENOENT + pane_dead==1 / FIFO / corrupt -> INDETERMINATE (6)
              ├─ valid -> EXITED / SIGNALED (0)                                    │
              └─ missing/mismatch -> INDETERMINATE (6)                             ▼
             │                                                           [Close socket and unlink owned record]
             ▼ (fresh instance and block scope check after record validation)
       [Close ONLY verified Sheba block + unlink owned record]
```

### 5.2 ReviewBridge v1 Synchronous Wait (`direct` AND `mux --wait`)

```text
[Verify copy-safe worktree + config + annotations (exit 2/3/4 before any write)]
        │
        ▼
[Verify 0700 reviews/ dir] -> [Atomic 0600 write <sid>.request.json]
        │
        ▼
[Pin (cwd_dev, cwd_ino) + build_child_launch_env() -> Launch host-local Neovim (direct | mux)]
        │
        ▼
[Await host-local process outcome]
  ├─ SPAWN_FAILED  ──► unlink owned request -> exit 5
  ├─ SERVER_DISCONNECTED / CLOSED_EXTERNALLY / INDETERMINATE ──► unlink owned request -> exit 6
  ├─ SIGNALED or EXITED(code != 0) ──► unlink owned request, preserve any result_path -> exit 6
  │                                     (NEVER return 0; NEVER fabricate closed_without_result!)
  └─ EXITED(code == 0):
        [Read result_basename via safeio.safe_read_bytes_at(..., require_owner=True, required_mode=0o600, max_bytes=4MiB) — NEVER os.path.exists or blocking O_RDONLY!]
        ├─ FileNotFoundError (genuinely absent) ──► unlink owned request -> emit synthetic ReviewResult v1
        │                                            (status="cancelled", reason="closed_without_result",
        │                                             summary=null, comments=[]) -> exit 0
        ├─ Valid safe-opened ReviewResult v1 ──► verify pinned inode & unlink owned request + result -> emit JSON -> exit 0
        └─ (InvalidInputError | PathError | StateIOError) [wrong owner, wrong mode != 0600, FIFO, dangling symlink, hardlink]
           OR corrupt / secret / escaping / protected / invalid schema
             ──► unlink owned request, PRESERVE unverified result_path untouched -> exit 6

*(Detached mode `--target pane|window` without `--wait`: once `"spawned"` is proven and `sheba review` exits `0`, ownership of `(request_path, result_path)` transfers to the detached caller/plugin, which consumes and cleans up both files when done; Sheba does not run a background daemon to prune detached artifacts.)*
```
