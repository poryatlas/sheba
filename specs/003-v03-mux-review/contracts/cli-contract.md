# CLI & ReviewBridge v1 Wire Contract (`v0.3`)

**Feature**: `003-v03-mux-review` | **Date**: 2026-12-10 | **Spec**: [spec.md](../spec.md)

---

## 0. Canonical Boundary & Exit-Code Matrix

### 0.1 Context-Specific Path, Data-File & Authorization Exit Codes
*(Single normative source across [spec.md](../spec.md), [data-model.md](../data-model.md), and [tasks.md](../tasks.md).)*

| Context | Violation | Exit Code | Boundary Handling |
| --- | --- | --- | --- |
| **`sheba mux status\|open\|run`** | Invalid CLI args/flags, invalid `--cwd`, secret-shaped `--title`/`session`, bad `:line[:col]`, **in-tree symlink or hardlink (`st_nlink > 1`)** target on `open` | **`2`** | `InvalidInputError` / `PathError(2)` |
| **`sheba mux status\|open\|run`** | Protected credential/session segment (`reject_protected_path`), escaping symlink/path outside authorized root, copied granted clone, copied linked worktree, or broken/unverifiable `.git` marker | **`4`** | `reject_protected_path()` (`exit 4`) / `ConflictOrDeniedError` (`exit 4`) |
| **`sheba review` worktree preflight** | Ordinary non-Git directory | **`2`** | `InvalidInputError` (`not_in_git_repo`) before request write |
| **`sheba review` worktree preflight** | Copied granted clone, copied linked worktree, broken/unverifiable `.git` marker, OR unsafe repo-local Git config `[include]` / transitive `objects/info/alternates` / `info/http-alternates` targeting protected/symlinked/escaping paths | **`4`** | `ConflictOrDeniedError` (`exit 4`) before invoking `git rev-parse`/`merge-base` or writing `request_path` |
| **`sheba review` partial-clone Git capability** | Repository declares partial-clone / promisor metadata (`extensions.partialClone`, `remote.*.promisor`, `remote.*.partialCloneFilter`, or `*.promisor` pack marker) AND selected `git` binary fails `git --no-lazy-fetch --version` capability probe | **`5`** | `HostUnavailableError(..., code="git_lazy_fetch_suppression_unavailable")` (`exit 5`) before invoking `git rev-parse`/`merge-base` or writing `request_path` |
| **`sheba review` inputs** (`--path`, positional path, `--focus`, `--annotations` file & paths, derived `request_path`/`result_path`) | Invalid syntax, escaping path (lexical or symlinked ancestor), **in-tree symlink or hardlink (`st_nlink > 1`)** on `--annotations` file, secret-shaped path component (including derived `request_path`/`result_path` via `safeio.reject_secret_persisted_paths`) or annotation prose, OR protected segment in review input | **`2`** | Catch `reject_protected_path()` / `PathError` at the review-input boundary and raise `InvalidInputError` (`exit 2`) BEFORE creating `request_path` |
| **`ReviewResult v1` returned file & comment paths** | Wrong owner or wrong mode (`!= 0600`, `InvalidInputError` from `_check_permissions`), FIFO, symlink (incl. dangling symlink), hardlink (`st_nlink > 1`), corrupt/duplicate-key/boolean-int/secret-bearing JSON, mismatched `session_id`, OR escaping/protected comment path | **`6`** | Catch `(InvalidInputError, PathError, StateIOError)` (including `reject_protected_path()`) at the result boundary and raise `StateIOError(..., code="invalid_review_result")` (`exit 6`), preserving `result_path` untouched |

### 0.2 Stream Ownership (`stdout` vs. `stderr`) & Error Envelope Contract
| Situation | Exit Code | `stdout` | `stderr` |
| --- | --- | --- | --- |
| Pre-pane / pre-outcome error (`exit 2`/`3`/`4`, unavailable backend/server `exit 5`, rejected `ExecHello` provenance → ALWAYS propagates `StateIOError(..., code="exec_provenance_mismatch")` `exit 6` on BOTH `rex` and `tmux` without wrapping in `VisibleRunOutcome`) | `2`–`6` | **Empty (`""`)** | `--json`: `{"error": {"code": "...", "message": "..."}}`; text: `sheba: <redacted message>` |
| `sheba mux run --wait` with verified `exited` or `signaled` `VisibleRunOutcome` | **`0`** | Structured run JSON (`outcome.status == "exited" \| "signaled"`) or text summary | Empty on successful cleanup. An unresolved cleanup emits the warning described below. |
| `sheba mux run --wait` with `spawn_failed` `VisibleRunOutcome` | **`5`** | With `--json`: structured run JSON (`outcome.status == "spawn_failed"`, `error_code`, `error_errno`); text: empty | `--json`: `{"error": {"code": "spawn_failed", "message": "..."}}`; text: `sheba: <redacted message>` |
| `sheba mux run --wait` with `closed_externally` / `server_disconnected` / `indeterminate` `VisibleRunOutcome` | **`6`** | With `--json`: structured run JSON (`outcome.status == ...`, `error_code`); text: empty | `--json`: `{"error": {"code": "<outcome.error_code>", "message": "..."}}`; text: `sheba: <redacted message>` |

If Sheba verifies the child outcome but cannot confirm cleanup of its pane or block, it preserves the verified outcome on stdout. With `--json`, stderr carries one line of the form `{"warning":{"code":"mux_cleanup_failed","message":"The owned mux pane or block survived cleanup."}}`. Text mode writes `sheba: <cleanup message>` on stderr. Other cleanup codes are `mux_cleanup_scope_changed`, `mux_cleanup_scope_unverified`, `mux_cleanup_server_replaced`, and `mux_cleanup_server_unreachable`. If the command itself fails, its error message includes the cleanup diagnostic and its exit code retains the original meaning.

*(Error output format (`errors_as_json` in `src/sheba/cli.py:main()`) MUST be determined strictly from Sheba's own option prefix **before** the first `"--"` separator — and excluding `_launch`/`_exec` — including on parse failure, so a child command's literal `--json` argument after `--` in `sheba mux run -- <cmd> --json` NEVER alters Sheba's own error format. All `stdout` and `stderr` outputs pass through Sheba's redaction helpers — `safeio.redact_secret_label`, `safeio.redact_secret_path`, and `redact_server_instance(backend, server_instance)` which for `tmux` redacts the socket path **before** appending `:<pid>` so 40-hex/credential-shaped socket basenames become `<redacted>:<pid>` identically across top-level `server_instance` and nested `pane_id.server_instance` in `status`, `open`, `run`, and detached `review` responses while retaining exact internal `PaneId` in memory for scope checks — so secret-shaped backend titles, labels, paths, or diagnostics never leak plaintext secrets.)*

---

## 1. Public `sheba mux` Commands

Public CLI subcommands are strictly `status`, `open`, and `run`. (`focus` and `close` remain internal `MuxAdapter` methods and are NOT public CLI verbs.)

### 1.1 `sheba mux status`
```text
sheba mux status [--backend rex|tmux|zellij] [--cwd DIR | -C DIR] [--json]
```
- **Preflight & copy-safe identity**: Validates `--cwd` (or current directory when omitted): invalid/non-existent `--cwd` → `exit 2`. Ordinary non-Git directories are permitted; when a `.git` marker is present, enforces copy-safe worktree identity — permitting fresh ungranted main clones and validly registered linked worktrees, while failing closed (`exit 4`) on copied granted clones (`cp -a` clone-id mismatch), copied linked worktrees with broken reverse `gitdir` pointers, and broken/unverifiable `.git` markers (e.g., deleted linked-worktree registration or `.git` symlink).
- **Side effects & redaction**: Zero disk writes, zero lock files, zero scrollback reads, zero server autostart (`--autostart=false`), zero Tailscale state mutations or credential opens. Backend-supplied `sessions[*].label`, `panes[*].title`, `panes[*].cwd`, `socket_path`, `server_instance`, AND nested `panes[*].pane_id.server_instance` are redacted via `safeio.redact_secret_label`, `safeio.redact_secret_path`, and `redact_server_instance` (redacting `tmux` socket paths **before** appending `:<pid>`) before JSON/text emission (retaining exact unredacted internal `PaneId` values in memory for scope checks).
  Public `versions.cli_version` and `versions.server_version` strings pass through `safeio.redact_host_version` during serialization.
- **Backend selection**: Follows the single canonical Backend, Socket & Session Resolution Table in [mux-adapter-contract.md §2](mux-adapter-contract.md#2-canonical-backend-socket--session-resolution-table-zero-silent-fallback). Zero silent fallback across backends.
- **Exit codes**:
  - `0`: Backend binary resolved and local server status verified (metadata-only).
  - `2`: Invalid CLI arguments, invalid `--cwd`, invalid `host.toml`, unsafe socket path/permissions.
  - `4`: Copied granted clone, unregistered/copied linked worktree, or broken `.git` marker detected at `--cwd`.
  - `5`: Selected backend unavailable, unimplemented (`zellij`), missing binary, ambiguous nested context, unverified `REX_BLOCK` default socket, or local server not running (`--autostart=false`).
  - `6`: Filesystem/kernel I/O failure or malformed server status payload.
- **`--json` output (`schema_version = 1`)**:
```json
{
  "schema_version": 1,
  "backend": "rex",
  "selection_source": "machine_config",
  "available": true,
  "capabilities": {
    "wait_exit_code": true,
    "structured_capture": true,
    "remote_server": true
  },
  "versions": {
    "cli_version": "1.0.1",
    "cli_api_revision": 31,
    "server_version": "1.0.1",
    "server_api_revision": 31
  },
  "server_instance": "430b6f2e-563e-4ac8-a1b4-7f62c31ee5d9",
  "socket_path": "/run/user/1000/rex/server.sock",
  "transport_verified": true,
  "tailscale_state": "disabled",
  "sessions": [
    { "session_id": "session:...", "label": "work", "window_count": 1, "pane_count": 2 }
  ],
  "panes": [
    {
      "pane_id": {
        "backend": "rex",
        "server_instance": "430b6f2e-563e-4ac8-a1b4-7f62c31ee5d9",
        "session": "session:...",
        "native_id": "block:...",
        "window_id": "window:..."
      },
      "title": "editor",
      "cwd": null,
      "focused": true
    }
  ],
  "next_action": null
}
```

### 1.2 `sheba mux open`
```text
sheba mux open [--split right|left|above|below | --window] [--size 10..90] [--title TEXT] [--no-focus] [--backend rex|tmux|zellij] [--cwd DIR | -C DIR] [--json] [--] <file[:line[:col]]>
```
*(No standalone `--line` / `--col` flags; matches FR-005 `file[:line[:col]]`. Supports `--` before `<file[:line[:col]]>` for filenames starting with `-`.)*
- **Target & cursor parsing (`<file[:line[:col]]>`)**:
  1. **Literal filename precedence**: First check whether the full raw argument resolves to an existing regular file inside the authorized root (`O_NOFOLLOW`/containment check against the verified Git worktree root inside a repo, or verified `--cwd` outside a repo). If yes → `line = None`, `col = None`.
  2. **Suffix parsing**: Only when the literal full string is not an existing file, parse from the right:
     - Trailing `:<line>:<col>` where both are positive base-10 integers (`>= 1`) → `(file_part, line, col)`.
     - Else trailing `:<line>` where `<line>` is a positive base-10 integer (`>= 1`) → `(file_part, line, 1)` (explicit default column `1`).
     - Reject `:0`, negative numbers, empty/non-integer trailing colons when the literal filename does not exist (`exit 2`).
  3. **Containment, no-follow single-link regular-file check & copy-safe identity**: Walk every path component relative to the authorized root with `O_DIRECTORY | O_NOFOLLOW` and verify `S_ISREG` + **`st_nlink == 1`** (rejecting BOTH in-tree symlinks and in-tree hardlinks with `exit 2`, and rejecting escaping symlinks/paths outside the authorized root or protected credential/session paths `auth.json`/`sessions/`/keychains with `exit 4` per §0.1). Screen `--title` against secret patterns (`exit 2`). Inside a Git repo, fresh ungranted main clones and validly registered linked worktrees are permitted; copied granted clones, unregistered/copied linked worktrees, and broken `.git` markers fail closed (`exit 4`).
- **Host-local editor invocation (completely independent of `[review_plugin]`)**:
  - Resolve `nvim_bin` strictly from `host.toml [mux].editor_binary` (if set) → `nvim` in the **authorized caller environment's `PATH`** (interpreting relative/empty `PATH` entries against caller `os.getcwd()` and normalizing to an absolute path via `os.path.abspath()`; never the mux server's `PATH`, never `[review_plugin].nvim_binary`). Missing/non-executable → `exit 5`.
  - Always launches host-local Neovim via literal `argv` through `_exec` (never client-side `rex open`, never `/bin/sh -c`):
    - Without line/col: `[nvim_bin, "--", abs_file]`
    - With line/col (`col` defaulting to `1`): `[nvim_bin, "-c", f"call cursor({line},{col})", "--", abs_file]` (where `line` and `col` are strictly validated positive integers — zero user string interpolation!).
- **Environment scrubbing & `cwd` binding**: Strips all unauthorized `host.toml` `granted-projects` `env_var`s (including server-inherited ones) per [mux-adapter-contract.md §3.2](mux-adapter-contract.md#32-authenticated-handshake-provenance-binding--explicit-spawned-proof) and enters the inode-verified `cwd` via `fchdir` inside `_exec`.
- **Target mode**: Default is split pane (`--split right`, `--size 50`); `--window` opens a new window (`--split` and `--window` are mutually exclusive → `exit 2`).
- **Exit codes**: `0` (opened & `"spawned"` confirmed), `2` (bad args/config/in-tree symlink or hardlink/secret-shaped `--title`), `4` (copied clone/worktree, broken `.git` marker, escaping target, or protected path), `5` (unavailable mux/editor binary or server, ambiguous session, or `spawn_failed`), `6` (rejected `ExecHello`, unexpected EOF/pre-exec death, I/O, or mux server disconnect).
- **`--json` output (`schema_version = 1`)**:
```json
{
  "schema_version": 1,
  "backend": "tmux",
  "selection_source": "default",
  "target_mode": "pane",
  "file": "/abs/worktree/src/sheba/cli.py",
  "line": 42,
  "col": 1,
  "pane_id": {
    "backend": "tmux",
    "server_instance": "/run/user/1000/tmux.sock:12345",
    "session": "$0",
    "native_id": "%3",
    "window_id": "@0"
  }
}
```
When no `:line[:col]` suffix was parsed, `"line": null` and `"col": null`.

### 1.3 `sheba mux run`
```text
sheba mux run [--split right|left|above|below | --window] [--size 10..90] [--title TEXT] [--no-focus] [--wait] [--backend rex|tmux|zellij] [--cwd DIR | -C DIR] [--json] -- <cmd...>
```
- **Argument transport & executable normalization**: Requires `--` followed by a non-empty literal `<cmd...>` array (`argv`). Missing `--` or empty `<cmd...>` exits `2`. Sheba determines its own `--json` error/output mode strictly from tokens **before** the first `--` (never inspecting child arguments after `--`). Screen `--title` against secret patterns (`exit 2`). When `argv[0]` is a bare command name (contains no `/`), resolve it in the caller's authorized `PATH` interpreting relative/empty `PATH` entries against the caller's process `os.getcwd()` and normalize via `os.path.abspath()` before transfer (`exit 5` if missing/non-executable); relative paths containing `/` resolve inside the `fchdir`-pinned `cwd`. Every token (including single-argument payloads with metacharacters or `NAME=value`) is transferred verbatim over the `_exec` peer-UID socket with zero `/bin/sh -c` evaluation. Public JSON output redacts `pane_id.server_instance` via `redact_server_instance` (redacting `tmux` socket path before appending `:<pid>`).
- **Check the executable path** before either backend creates a pane or window. Reject protected credential or session segments with a redacted exit `4`. This applies to explicit paths resolved against the pinned target `cwd` and to the executable selected from the caller's `PATH`. Pass `argv[1:]` through literally, even when an argument looks like a path.
- **Working directory & env scrubbing**: Validates `cwd` (authorized worktree/root; copy-safe identity rules identical to `status`/`open`, rejecting broken `.git` markers `exit 4`; pins `(st_dev, st_ino)` for `fchdir`; never falls back to `$HOME`) and scrubs unauthorized `host.toml` `granted-projects` `env_var`s (including server-inherited variables) per [mux-adapter-contract.md §3.2](mux-adapter-contract.md#32-authenticated-handshake-provenance-binding--explicit-spawned-proof) before spawning.
- **Process exit codes & streams (`--wait`)**: Follows §0.2 strictly (`0` on verified `exited` or `signaled`; `2` on invalid CLI/config/cwd; `4` on copied/broken clone/worktree or protected path; `5` on unavailable backend/server or `spawn_failed`; `6` on `server_disconnected`, `closed_externally`, `indeterminate`, rejected `ExecHello`, or I/O failure). When `--wait --json` produces a `VisibleRunOutcome`, `stdout` emits the structured JSON below and `stderr` emits the redacted error JSON on `exit 5`/`6`.
  A bare executable missing from caller `PATH` fails before pane creation with exit `5`, empty stdout, and `spawn_failed` on stderr.
- **`--json` output (`schema_version = 1`)**:
```json
{
  "schema_version": 1,
  "backend": "rex",
  "selection_source": "cli",
  "target_mode": "pane",
  "waited": true,
  "pane_id": {
    "backend": "rex",
    "server_instance": "430b6f2e-563e-4ac8-a1b4-7f62c31ee5d9",
    "session": "session:...",
    "native_id": "block:...",
    "window_id": "window:..."
  },
  "outcome": {
    "status": "exited",
    "exit_code": 4,
    "signal": null,
    "error_code": null,
    "error_errno": null
  }
}
```
When `--wait` is omitted, `"waited": false` and `"outcome": null`.

---

## 2. Public `sheba review` Command & Wire Schemas

### 2.1 CLI Grammar
```text
sheba review [range_or_path]
             [--base REF --head REF]
             [--path RELPATH ...]
             [--focus PATH[:LINE[:COL]]]
             [--annotations FILE|-]
             [--target pane|window|direct]
             [--backend rex|tmux|zellij]
             [--cwd DIR | -C DIR]
             [--wait]
             [--json]
```

### 2.2 Canonical Diff Selector Decision Table (`exit 2` on invalid, duplicate, or conflicting selectors)

All literal-file disambiguation runs strictly against the **verified Git worktree root resolved from `--cwd`** (never the unvalidated process cwd, and never following symlinks outside the worktree). Every internal Git subprocess uses ONE controlled minimal environment (`build_safe_git_env`): keeping only caller `PATH` (and non-protected `TMPDIR` if set) plus `LC_ALL=C`, stripping **ALL** ambient `GIT_*` variables (including `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_NAMESPACE`, `GIT_CEILING_DIRECTORIES`, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_NOSYSTEM`, `GIT_TRACE2_EVENT`, `GIT_TEMPLATE_DIR`, `GIT_ALLOW_PROTOCOL`), `HOME`, and `XDG_CONFIG_HOME`, and explicitly setting `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_SYSTEM=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=true`, `GIT_OPTIONAL_LOCKS=0`, **`GIT_NO_LAZY_FETCH=1`**, and **`GIT_ALLOW_PROTOCOL=""`** (empty protocol allowlist taking precedence over any repository `protocol.<name>.allow = always` setting, independently denying all transports!). **Confined descriptor-relative preflight (BEFORE invoking `git rev-parse` or `git merge-base`)**:
1. **Descriptor-relative config & include inspection (zero path-based reopen by Git)**: Read `<common_dir>/config` (and `<git_dir>/config.worktree` if present) strictly via descriptor-relative `safeio.safe_read_bytes(...)` (`O_DIRECTORY | O_NOFOLLOW`, `S_ISREG`, `st_nlink == 1`, `<= MAX_DATA_FILE_BYTES`) and pipe the already-read bytes on `stdin` to `git config --no-includes --file - --null --list` invoked from **`cwd="/"`** under `build_safe_git_env()` (zero repository discovery, zero disk reopen!). Recursively inspect every declared `include.path` and `includeif.*.path` (bounded depth `<= 8`, cycle-checked, reading each allowed target via `safeio.safe_read_bytes` and piping to `--file -`): any `~`, symlink, protected path (`reject_protected_path`), or include outside `<common_dir>` fails closed with **`ConflictOrDeniedError(..., code="unsafe_git_config_include")` (`exit 4`)**.
2. **Transitive object-store confinement (`objects/info/alternates` & `info/http-alternates`)**: Starting from `<common_dir>/objects`, perform a bounded BFS (depth `<= 8`, visited `(st_dev, st_ino)` cycle set): at EVERY object store `obj_dir`, reject presence of `info/http-alternates` (`exit 4`), read `info/alternates` via descriptor-relative `safeio.safe_read_bytes(obj_dir, "info/alternates")` (`FileNotFoundError` = clean), parse non-empty non-`#` lines (supporting Git quoted alternate paths; rejecting malformed quotes/NUL/control chars `exit 4`), resolve relative paths against `obj_dir`, enforce `reject_protected_path` before opening, verify the target directory via `O_DIRECTORY | O_NOFOLLOW` (`st_dev, st_ino` — rejecting symlinks/non-dirs `exit 4`), and enqueue it to inspect ITS `info/alternates` and `info/http-alternates` transitively (`exit 4` on depth `> 8` or any violation).
3. **Partial-clone capability probe & hardened ref/merge-base execution**: Detect any partial-clone / promisor indicator across the parsed config (`extensions.partialclone` set, any `remote.<name>.promisor` truthy Git bool, OR any **`remote.<name>.partialclonefilter`** key) and across `<common_dir>/objects/pack` plus verified alternate `pack/` directories (any `*.promisor` file). Probe the selected `git` binary's lazy-fetch suppression capability via `git --no-lazy-fetch --version` run from `cwd="/"` under `build_safe_git_env()` (zero repository opens):
   - If **`rc != 0`** (e.g., Git `< 2.40` lacking `--no-lazy-fetch` / `GIT_NO_LAZY_FETCH`) AND **any** partial-clone / promisor indicator is present → **fail closed immediately with `HostUnavailableError(..., code="git_lazy_fetch_suppression_unavailable")` (`exit 5`)** BEFORE invoking `git rev-parse` / `merge-base` and BEFORE writing `request_path`!
   - Otherwise, run `git [--no-lazy-fetch when supported] -C <verified_worktree_path> -c protocol.allow=never -c credential.helper= -c core.fsmonitor=false -c core.hooksPath=/dev/null rev-parse --verify --end-of-options <ref>^{commit}` and `merge-base -- <A> <B>` under `build_safe_git_env()` (where **`GIT_ALLOW_PROTOCOL=""`** takes precedence over any repository `protocol.<name>.allow` directive to deny **all** transports independently, reinforced by `-c protocol.allow=never`, `--no-lazy-fetch`, and `GIT_NO_LAZY_FETCH=1`!). Every ref (`--base`, `--head`, `A`, `B`) is validated non-empty, control-char-free, not starting with `-` (`exit 2` if invalid/unresolvable; field-aware secret screening permits legitimate 40/64-hex Git SHAs). Every path is validated as a normalized worktree-relative POSIX path without leading `/`, `..`, NUL/control chars, protected segments, or credential-shaped components (`exit 2` per §0.1), and existing ancestors are verified via `O_NOFOLLOW` not to escape `worktree_path`.

For a registered linked worktree with an absolute `commondir`, verify the common directory's identity for every selector. Working-tree and paths-only reviews that require no ref lookup can proceed without directory traversal through `/dev/fd`. If a lookup requires that facility and the descriptors cannot be pinned for Git, exit `4` before the lookup or request publication.

**Rejected with `exit 2`**:
- Incomplete ref pair (only `--base` or only `--head`).
- Conflicting selectors (`--base`/`--head` combined with positional `range_or_path`).
- Duplicate normalized paths (e.g., repeated `--path a.py --path a.py` or positional `a.py` + `--path a.py` — zero silent deduplication!).
- Malformed range syntax (`..B`, `A..`, `...B`, `A...`, `A....B`, multiple `..` operators) when not an existing literal file in the verified worktree.

| Inputs | Literal file exists in verified `--cwd` worktree? | `diff.mode` | `base_ref` | `head_ref` | `paths` |
| --- | --- | --- | --- | --- | --- |
| No positional, no `--base`/`--head`, no `--path` | n/a | `"working_tree"` | `null` | `null` | `[]` |
| `--base A --head B` (+ optional `--path ...`) | n/a | `"range"` | `A` | `B` | unique normalized `--path` list (`[]` if none) |
| Positional `A...B` (+ optional `--path ...`) | **No** | `"range"` | `git merge-base -- A B` SHA | `B` | unique normalized `--path` list (`[]` if none) |
| Positional `A..B` (+ optional `--path ...`) | **No** | `"range"` | `A` | `B` | unique normalized `--path` list (`[]` if none) |
| Positional `P` containing `..` or `...` (+ optional `--path ...`) | **Yes** | `"paths"` | `null` | `null` | `[norm(P), *norm(--path)]` (all unique) |
| Positional `P` without `..` (+ optional `--path ...`) | n/a | `"paths"` | `null` | `null` | `[norm(P), *norm(--path)]` (all unique) |
| No positional, no `--base`/`--head`, repeatable `--path ...` | n/a | `"paths"` | `null` | `null` | `norm(--path)` (`len >= 1`, all unique) |

A `--path` group accepts multiple path filters in order. When there is no separate positional selector, the last extra value of a group can also supply the positional range. For example, `--path src/a.py HEAD..HEAD` reviews that range with the file filter. An existing literal file takes precedence. For a missing file spelled `A..B` or `A...B`, one known ref selects range mode and both refs must then resolve. If neither endpoint resolves, the grouped value remains a path. A trailing range conflicts with explicit `--base` and `--head`. To force strict range resolution, put the range before `--path` or after `--`. To force a literal filename, including a deleted file named `HEAD..HEAD`, give it its own `--path HEAD..HEAD` option or spell it `./HEAD..HEAD` inside the group.

### 2.3 Target, Environment Filtering, Launch & Synchronous Result Matrix
- Missing `[review_plugin]` in `host.toml` → **`exit 3`** (`missing_review_plugin`) before creating any request file.
- Incomplete or invalid `[review_plugin]` → **`exit 2`**.
- Effective target: `--target` > `host.toml [review_plugin].target_mode` > **`"direct"`**.
- `--backend` paired with `--target direct` (or effective `"direct"`) → **`exit 2`** (conflicting options).
- **Consistent final-directory & environment binding (BOTH `direct` and `mux`)**:
  - Pin the verified Git worktree root by `(st_dev, st_ino)` and enter via `O_DIRECTORY | O_NOFOLLOW` + `fchdir` (in `direct` mode: save/restore parent cwd fd via `fchdir` around `subprocess.Popen` in the single-threaded CLI; in `mux` mode: inside `_exec`).
  - Git selector probes and direct editor launches can save the caller cwd by search-only descriptor when necessary. They restore the saved directory by descriptor. With inherited `SIGCHLD` ignore, they wait with the default disposition in the single-threaded CLI and restore the caller's disposition afterward. If changing the disposition is unavailable, the command fails closed with exit `6` and `child_status_unavailable`.
  - Apply the **identical** `build_child_launch_env()` final-`cwd` filter in BOTH `direct` and `mux` modes: start from caller env (preserving ordinary caller-only vars), set explicit non-secret `SHEBA_REVIEW_*` vars (for `lua_module` / `ex_command`), overlay only allowed pane terminal context keys in mux `_exec`, and delete all unauthorized `host.toml` `granted-projects` `env_var`s **LAST** (per [mux-adapter-contract.md §3.2](mux-adapter-contract.md#32-authenticated-handshake-provenance-binding--explicit-spawned-proof)).
  - Resolve `nvim_binary` (`[review_plugin].nvim_binary` → `[mux].editor_binary` → `nvim` in caller `PATH`) or bare `argv_template[0]` in caller `PATH` (resolving relative/empty `PATH` entries against caller `os.getcwd()` and normalizing to an absolute path via `os.path.abspath()`) before launch (`exit 5` if missing/non-executable).
- **Direct-mode terminal ownership, stdio & JSON-only `stdout` contract**:
  - Always read `--annotations -` from `stdin` to EOF **before** launching Neovim.
  - **Child `stdin` reattachment (independent of `--json`)**: Whenever `--annotations -` consumed `stdin` OR Sheba's `stdin` is not a TTY (including interactive text-mode callers running `cat notes.json | sheba review --annotations -` while `stdout` is still a TTY!), open `/dev/tty` (`os.open("/dev/tty", os.O_RDWR)`) if a controlling terminal is available and attach child `stdin` to `/dev/tty` (closing the fd in the parent after spawn); if no controlling terminal exists (headless/CI/agent), pass `stdin=subprocess.DEVNULL`.
  - **Child `stdout`/`stderr` isolation (JSON-only `stdout` guarantee)**: Whenever `--json` is active OR Sheba's `stdout` is not a TTY (e.g., redirected pipe/file): Neovim MUST NEVER write to Sheba's `stdout`! Attach child `stdout` and `stderr` to `/dev/tty` if openable (reusing the same controlling-TTY fd if opened above) so interactive Neovim runs cleanly on the controlling TTY while Sheba's `stdout` stays 100% pure JSON; otherwise (headless/CI/agent) redirect child `stdout` and `stderr` to `subprocess.DEVNULL`.
- **Detached mux mode (`--target pane|window` WITHOUT `--wait`) & artifact ownership**:
  - Screens derived `request_path` and `result_path` (alongside `repo_root` and `worktree_path`) via `safeio.reject_secret_persisted_paths(...)` BEFORE publication (`exit 2` with zero writes if any runtime/worktree path component is credential-shaped), writes atomic `0600` `ReviewRequest v1`, spawns host-local Neovim via `MuxAdapter`, verifies `"spawned"` proof, and exits `0` emitting (with `pane_id.server_instance` redacted at the serialization boundary):
    ```json
    {
      "schema_version": 1,
      "session_id": "rev_...",
      "target_mode": "pane",
      "request_path": "/run/user/1000/sheba/reviews/rev_....request.json",
      "result_path": "/run/user/1000/sheba/reviews/rev_....result.json",
      "pane_id": { "...": "..." }
    }
    ```
  - **Detached artifact ownership & retention**: Once `"spawned"` is confirmed and the launching `sheba review` CLI exits `0`, ownership of the `(request_path, result_path)` pair transfers to the detached caller/plugin, which reads `request_path`, optionally writes atomic `0600` `result_path`, and removes both files when finished (Sheba runs zero background GC daemons).
- **Synchronous wait matrix (identical for BOTH `direct` AND `mux --wait`)**:
  - Result presence and reading MUST reuse `safeio`'s non-blocking `dir_fd` safe-read path (`safeio.safe_read_bytes_at(dir_fd, name, require_owner=True, required_mode=0o600, max_bytes=MAX_DATA_FILE_BYTES)`, backed by `_regular_file_fd` performing `_stat_file_at` + `_check_regular_file` + `O_PATH | O_NOFOLLOW` with direct-open fallback + **`O_NONBLOCK | O_CLOEXEC`** + `fstat` inode pinning, returning `(raw_bytes, read_stat)`): ONLY `FileNotFoundError` (`ENOENT`) means genuinely absent; a **FIFO / named pipe** (even with no writer — never blocks!), `ELOOP` (including a **dangling symlink**!), hardlink (`st_nlink != 1`), wrong owner or wrong mode (`!= 0600`, raising `InvalidInputError` from `_check_permissions`), directory/device/socket, or schema/secret/path error raises `(InvalidInputError, PathError, StateIOError)` and MUST be translated at the read boundary to `StateIOError(..., code="invalid_review_result")` (**`exit 6`**, preserving `result_path` untouched).
  - **Producer vs. consumer zero-secret obligations**: Sheba as producer MUST write zero plaintext secrets into `ReviewRequest v1`, `stdout`, `stderr`, or logs; as consumer of an external plugin's `ReviewResult v1`, Sheba rejects any secret-bearing payload (`exit 6`), emits only redacted diagnostics on `stderr` with zero `stdout` emission, and leaves the unverified `result_path` untouched.

| Host-Editor Outcome | `result_path` Inspection (`safeio.safe_read_bytes_at`, `require_owner=True`, `required_mode=0o600`) | CLI Exit | Output | `request_path` / `result_path` Retention |
| --- | --- | --- | --- | --- |
| `SPAWN_FAILED` | n/a | `5` | Redacted error | Unlink owned `request_path`; leave any `result_path` untouched |
| `SERVER_DISCONNECTED` / `CLOSED_EXTERNALLY` / `INDETERMINATE` | n/a | `6` | Redacted error | Unlink owned `request_path` (if safe); leave any `result_path` untouched |
| `EXITED(code != 0)` or `SIGNALED` | Any (absent, valid, or invalid) | `6` | Redacted error (`editor_failed`; **never** returns `0`, **never** fabricates `closed_without_result`) | Unlink owned `request_path`; **preserve** any `result_path` untouched |
| `EXITED(0)` | **Valid** `0600` `ReviewResult v1` | `0` | Validated `ReviewResult v1` JSON | Verify pinned `(st_dev, st_ino)` matches `read_stat`, then unlink owned `request_path` AND `result_path` via `dir_fd` |
| `EXITED(0)` | **Unsafe / Invalid** (incl. **wrong mode `!= 0600`**, wrong owner, **FIFO/named pipe**, dangling symlink, hardlink, corrupt/unknown/secret/escaping JSON) | `6` | Redacted error (`invalid_review_result`) | Unlink owned `request_path`; **preserve** unverified `result_path` untouched |
| `EXITED(0)` | **Genuinely absent** (`FileNotFoundError` on `safe_read_bytes_at`) | `0` | Synthetic `ReviewResult v1` (`status="cancelled"`, `reason="closed_without_result"`, `summary=null`, `comments=[]`) | Unlink owned `request_path` |

### 2.4 `--focus`, `--annotations FILE|-` & Shared Strict Wire Validation Rules (`src/sheba/review/protocol.py`)
- **`--focus PATH[:LINE[:COL]]`**: Applies literal worktree path precedence first (identical right-to-left `:INT:INT` / `:INT` parsing as `sheba mux open`): `--focus src/a.py` defaults to `line = 1, col = 1`; `--focus src/a.py:42` defaults to `col = 1`; invalid `:0`/negative/non-integer suffixes exit `2`.
- **`--annotations FILE|-`**:
  - Root JSON shape: a JSON **array** of `0..1000` `ReviewAnnotation` objects (`[]` is valid), bounded at `4 MiB` (`MAX_DATA_FILE_BYTES`; stdin capped at `MAX_DATA_FILE_BYTES + 1`).
  - Relative `FILE` resolves against the verified `--cwd` worktree root; absolute `FILE` opens its canonical parent directory + leaf via `safeio.safe_read_bytes` (`O_DIRECTORY | O_NOFOLLOW` component walk, `S_ISREG`, **`st_nlink == 1`**, rejecting BOTH in-tree and escaping symlinks/hardlinks as well as protected segments with `exit 2` per §0.1).
  - Examples:
    ```sh
    # File input (relative to verified --cwd worktree)
    sheba review main..HEAD --annotations notes/findings.json --wait --json
    # Stdin input (array root; works in direct mode via /dev/tty or headless DEVNULL)
    printf '[{"id":"a1","path":"src/sheba/cli.py","start_line":10,"end_line":12,"side":"new","severity":"warning","title":"Check rc","body":"Inspect exit code.","suggestion":null}]\n' \
      | sheba review main..HEAD --annotations - --wait --json
    ```
- **Shared wire validation** (applied identically to `--annotations` input → `exit 2` before publication, and `ReviewResult v1` → `exit 6` preserving `result_path`):
  - Bounded read capped at `safeio.MAX_DATA_FILE_BYTES` (4 MiB).
  - Strict UTF-8 decoding (`errors="strict"`).
  - Strict JSON parsing rejecting duplicate keys (`object_pairs_hook`) and non-finite constants (`NaN`, `Infinity`, `-Infinity`).
  - Strictly closed key sets (zero unknown keys, zero missing keys).
  - Strict exact Python types: **`type(v) is int`** for ALL integer fields (rejecting JSON booleans `true`/`false` everywhere: `schema_version`, `focus.line`, `focus.col`, `annotations[*].start_line`, `annotations[*].end_line`, `comments[*].start_line`, `comments[*].end_line`), `type(v) is str` for strings, `type(v) is list` for arrays, `type(v) is dict` for objects.
  - Lexical worktree-relative normalized paths in `protocol.py` (zero leading `/`, zero `..`, zero NUL/control chars, zero protected segments, zero credential-shaped path components) PLUS filesystem `O_NOFOLLOW` ancestor-containment checks in `bridge.py` (rejecting existing symlinked ancestors resolving outside `worktree_path`).
  - Field-aware secret-pattern rejection (`contains_secret_pattern` / `contains_secret_component` / `safeio.reject_secret_persisted_paths`) on ALL free-text fields (`annotations[*].{id, title, body, suggestion}`, `ReviewResult.{reason, summary}`, `comments[*].body`) AND ALL persisted path components in `ReviewRequest v1` & detached responses (`repo_root`, `worktree_path`, `request_path`, `result_path`, `diff.paths`, `focus.path`, `annotations[*].path`) while accepting legitimate 40/64-hex Git commit SHAs in `base_ref`/`head_ref`.

### 2.5 Closed `ReviewRequest v1` Wire Schema (`0600` inside `0700` `reviews/`)
Exact top-level keys: `{"schema_version", "session_id", "repo_root", "worktree_path", "diff", "focus", "annotations", "result_path"}`.
```json
{
  "schema_version": 1,
  "session_id": "rev_0123456789abcdef01234567",
  "repo_root": "/abs/path/to/repo",
  "worktree_path": "/abs/path/to/worktree",
  "diff": {
    "mode": "range",
    "base_ref": "main",
    "head_ref": "HEAD",
    "paths": ["src/sheba/cli.py"]
  },
  "focus": {
    "path": "src/sheba/cli.py",
    "line": 42,
    "col": 1
  },
  "annotations": [
    {
      "id": "a1",
      "path": "src/sheba/cli.py",
      "start_line": 40,
      "end_line": 48,
      "side": "new",
      "severity": "warning",
      "title": "Unchecked exit code",
      "body": "Explain the risk concisely.",
      "suggestion": null
    }
  ],
  "result_path": "/run/user/1000/sheba/reviews/rev_0123456789abcdef01234567.result.json"
}
```

### 2.6 Closed `ReviewResult v1` Wire Schema (Safe-Open Validated; `exit 6` on any failure)
Exact top-level keys: `{"schema_version", "session_id", "status", "reason", "summary", "comments"}`.
Exact comment keys: `{"path", "start_line", "end_line", "side", "body", "action"}`.
- `schema_version`: integer `1` (`type(v) is int`).
- `session_id`: exact string match with `ReviewRequest.session_id`.
- `status`: `"submitted"` | `"cancelled"`.
- `reason`: MUST be `null` when `status == "submitted"`; when `status == "cancelled"`, MUST be `null` or a JSON string (`type(v) is str`, including `""` if explicitly emitted by a plugin, matching FR-008; zero secret patterns; synthesized as `"closed_without_result"` on clean editor `exit 0` with genuinely absent `result_path`).
- `summary`: `null` or string (zero secret patterns).
- `comments`: JSON list (`len <= 1000`) of objects where `path` is strictly worktree-relative (no leading `/`, no `..`, no NUL/control chars, no protected segments), `1 <= start_line <= end_line` (`type is int`), `side` in `{"old", "new"}`, `body` non-empty string (zero secret patterns), `action` in `{"comment", "request_change", "approve", "question"}`.
- Rejections (`exit 6`): wrong mode (`!= 0600`) or wrong owner (`st_uid != euid`, `InvalidInputError`), FIFO / named pipe (rejected non-blockingly via `safeio.safe_read_bytes_at`), symlink (including dangling symlink), hardlink (`st_nlink != 1`), non-regular file, oversized (`> 4 MiB`), invalid UTF-8, duplicate JSON keys, `NaN`/`Infinity`, unknown keys, missing keys, wrong `schema_version`/`session_id`, invalid enums/types (including booleans for ints), secret patterns in text fields, or escaping/protected comment paths. On rejection, `result_path` is left untouched (never unlinked).

---

## 3. Private Internal `sheba _exec` Command & Public `sheba completion`

### 3.1 Private `sheba _exec` (Not Listed in Public Help or Completion)
```text
sheba _exec --endpoint <abs_sock_path> --id <32-hex-invocation-id>
```
- The installed module dispatches `_exec` from `src/sheba/__main__.py` before importing the public CLI. Direct calls to `src/sheba/cli.py:main()` also dispatch `_exec` before public CLI initialization. Public help and completion omit the private command.
- Validates `--endpoint` is an absolute Unix socket path, connects, verifies server peer UID (`SO_PEERCRED` / `LOCAL_PEERCRED` == `os.geteuid()`), sends the provenance hello `{"schema_version": 1, "invocation_id": id, "executable": ..., "package_root": ...}`, receives the closed `ExecEnvelope`, enters `(cwd_dev, cwd_ino)` via `O_DIRECTORY | O_NOFOLLOW` + `fchdir`, builds `final_env`, executes via kernel-verified completed-`execve` spawn (macOS atomic `os.posix_spawn`; Linux `PTRACE_TRACEME` + `PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL` → `PTRACE_EVENT_EXEC` + immediate `PTRACE_DETACH`) with explicit `"spawned"` / `"spawn_failed"` / `"indeterminate"` reply, for a requested completion wake keeps the authenticated socket until after atomically publishing the record per [mux-adapter-contract.md](mux-adapter-contract.md), and opens zero config/state/credential files.

### 3.2 Static `sheba completion` Additions (`src/sheba/completion.py`)

The installed launcher prints a pre-generated UTF-8 script for the exact two-argument forms `completion bash`, `completion fish`, and `completion zsh`. This path skips Python initialization, including executable `.pth` lines, `sitecustomize`, `usercustomize`, and Python exit callbacks. Other argument lists go through the CLI parser.

Set `SHEBA_COMPLETION_PYTHON=1` to use the interpreter selected by the installation and its normal startup and shutdown hooks. Any nonempty `PYTHONIOENCODING`, including `utf-8` or `utf-16le`, selects this path automatically. With UTF-8 output the Python and static paths produce identical script bytes. A failed output write returns exit `6` and reports the error on stderr.

The installed command targets a median below 30 ms for each shell with three warm-ups and 15 measured launches. Generating a script requires zero disk writes, lock files, or reads of Sheba configuration, state, or credentials. Shell execution is verified separately.

The renderer in `scripts/render-completion.py` provides public candidates for `mux status`, `mux open`, `mux run`, and `review`, including their public flags. Candidates depend on the command and option.

- `review --target` offers `pane window direct`.
- `claim`, `release`, `sync`, and `recover` offer `project_models project_settings user_config user_mcp_config user_plugins` for `--target`.
- `--backend` offers `rex tmux zellij` and `--split` offers `right left above below`.
- Scripts exclude `_exec`, `_launch`, private machine and profile identifiers, and the internal `mux` operations `focus` and `close`. The public flags `--focus` and `--no-focus` remain available.
