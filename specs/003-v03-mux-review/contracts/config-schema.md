# Configuration & Local Storage Contract (`v0.3`)

**Feature**: `003-v03-mux-review` | **Date**: 2026-12-10 | **Spec**: [spec.md](../spec.md)

This contract defines the additive `v0.3` closed TOML tables in `$XDG_CONFIG_HOME/sheba/host.toml` (`0600` in `0700` dir) and the `0700` runtime directories used by `MuxAdapter` and `ReviewBridge v1`.

---

## 1. Layer Permissions Matrix

| TOML Table | `global/config.toml` | `host.toml` (`0600`) | `<worktree>/sheba.toml` |
| --- | --- | --- | --- |
| `[mux]` | **Forbidden (`exit 2`)** | **Allowed** | **Forbidden (`exit 2`)** |
| `[mux.rex]` | **Forbidden (`exit 2`)** | **Allowed** | **Forbidden (`exit 2`)** |
| `[mux.tmux]` | **Forbidden (`exit 2`)** | **Allowed** | **Forbidden (`exit 2`)** |
| `[review_plugin]` | **Forbidden (`exit 2`)** | **Allowed** | **Forbidden (`exit 2`)** |

All existing `v0.1` and `v0.2` keys in `global/config.toml`, `host.toml`, and `<worktree>/sheba.toml` remain unchanged (`schema_version = 1`). Any unknown key inside `[mux]`, `[mux.rex]`, `[mux.tmux]`, or `[review_plugin]` fails closed with `exit 2` (with redacted `local.line.X.column.Y` coordinates on TOML syntax errors in `host.toml`, verified via `sheba check` / `sheba doctor` as well as `sheba mux` / `sheba review`).

---

## 2. `host.toml` `[mux]` Schema

```toml
schema_version = 1

[mux]
backend = "rex"                                # Optional: "rex" | "tmux" | "zellij"
editor_binary = "/usr/bin/nvim"                # Optional: canonical absolute executable path

[mux.rex]
binary = "/bin/rex"                            # Optional: canonical absolute executable path
socket = "/run/user/1000/rex/server.sock"      # Optional: local Unix socket path or "unix:///abs/path"
session = "work"                               # Optional: default session ID or label
timeout_seconds = 10                           # Optional: integer 1..300 (default 10; control-plane RPCs only)

[mux.tmux]
binary = "/usr/bin/tmux"                       # Optional: canonical absolute executable path
socket = "/run/user/1000/tmux.sock"            # Optional: private -S socket path (mutually exclusive with socket_name)
# socket_name = "sheba-dev"                    # Optional: private -L server name (mutually exclusive with socket)
session = "work"                               # Optional: default session name or $id
```

### Validation Rules (`exit 2` on violation)

1. **`[mux]` allowed keys**: `{"backend", "editor_binary", "rex", "tmux"}`.
   - `backend`: must be in `{"rex", "tmux", "zellij"}`. Selecting `"zellij"` parses cleanly and fails closed with `exit 5` (`backend_unimplemented`) at runtime without silent fallback.
   - `editor_binary`: must be an absolute POSIX path (`startswith("/")`, not `//`), no path interpolation/traversal (`..`), no control chars, no protected segments.
2. **`[mux.rex]` allowed keys**: `{"binary", "socket", "session", "timeout_seconds"}`.
   - `binary`: absolute POSIX path (same rule as `editor_binary`). An explicit binary uses the CLI for Rex control calls.
   - `socket`: MUST identify a machine-local Unix socket only. Accepts either `/abs/path` or `unix:///abs/path` (stripped and normalized to `/abs/path`). Rejects `http://`, `https://`, `tcp://`, `unix:/single-slash`, bare hostnames/labels, `host:port`, relative paths, `..`, `//`, control chars, interpolation (`$`, `` ` ``), and protected segments (`auth.json`, `sessions`, keychains, etc.). At connection time, if the socket exists it must be a local Unix socket (`S_ISSOCK`) owned by `euid`, non-symlinked (`O_NOFOLLOW`/`lstat`), with exact socket mode **`stat.S_IMODE(st.st_mode) == 0o600`** (rejecting `0700`, `0660`, `0644`, etc. with `exit 2`).
   - `session`: non-empty string (`1..128` chars), no control chars, no leading `-`, zero credential/secret patterns (`exit 2`).
   - `timeout_seconds`: strict integer (`type(v) is int`, excluding `bool`), `1 <= v <= 300`. Applies to control-plane RPCs and startup handshakes, never terminating healthy long-running `rex wait` reviews.
3. **`[mux.tmux]` allowed keys**: `{"binary", "socket", "socket_name", "session"}`.
   - `socket` and `socket_name` are mutually exclusive (`exit 2` if both present).
   - `socket`: canonical absolute POSIX path (same local-only non-protected rules as `[mux.rex].socket`). At connection time (identical rule for explicit `-S` and `$TMUX` socket paths), if the socket exists it must be a non-symlink `S_ISSOCK` owned by `euid` satisfying EITHER (a) exact socket mode **`stat.S_IMODE(sock_st.st_mode) == 0o600`**, OR (b) canonical non-symlink `euid`-owned enclosing directory (`O_DIRECTORY | O_NOFOLLOW`) with exact mode **`0o700`** combined with zero world/special bits on the socket (`stat.S_IMODE(sock_st.st_mode) & 0o7007 == 0`, accommodating `$TMUX` pointing to a `-L`/default socket inside `0700` `tmux-<uid>/` while rejecting group/world sockets in loose/shared directories with `exit 2`).
   - `socket_name`: matches `^[A-Za-z0-9._-]{1,64}$`, not `.` or `..`, not a protected segment. Before invoking `tmux -L <socket_name>` (and identically for the default socket `<TMUX_TMPDIR|/tmp>/tmux-<uid>/default`), Sheba resolves `<TMUX_TMPDIR|/tmp>/tmux-<uid>/<socket_name>` read-only in Python (never letting `tmux` auto-create `tmux-<uid>/` during `status`!): missing directory or socket fails closed `exit 5` with zero disk writes; existing directory and socket MUST satisfy BOTH (1) enclosing `tmux-<uid>` directory is a non-symlink `euid`-owned directory (`O_DIRECTORY | O_NOFOLLOW`) with exact mode **`0o700`** AND (2) socket inside it (`dir_fd` `lstat`) is a non-symlink `euid`-owned `S_ISSOCK` with **`stat.S_IMODE(sock_st.st_mode) & 0o7007 == 0`** (accepting stock `tmux 3.5a`'s `0660` and `0600` strictly inside `0700` `tmux-<uid>/`, rejecting any loose enclosing directory or world/special socket bits with `exit 2`).
   - `session`: non-empty string (`1..128` chars), no control chars, no leading `-`, zero credential/secret patterns (`exit 2`).

---

## 3. `host.toml` `[review_plugin]` Schema

### Mode 1: Standard Lua Module Hook (`mode = "lua_module"`)
```toml
[review_plugin]
mode = "lua_module"                 # Optional when `module` is set and `command`/`argv_template` are absent
module = "my_ai_review"             # Required: ^[A-Za-z0-9_.-]+$ (no leading/trailing '.' or '..')
nvim_binary = "/usr/bin/nvim"       # Optional: absolute path overriding [mux].editor_binary / caller PATH
target_mode = "direct"              # Optional: "direct" (default) | "pane" | "window"
```

### Mode 2: Ex Command Hook (`mode = "ex_command"`)
```toml
[review_plugin]
mode = "ex_command"                 # Required
command = "AiDiffReview"            # Required: ^[A-Z][A-Za-z0-9_]*$
nvim_binary = "/usr/bin/nvim"       # Optional
target_mode = "pane"                # Optional: "direct" (default) | "pane" | "window"
```

### Mode 3: Custom Literal `argv_template` Hook (`mode = "argv_template"`)
```toml
[review_plugin]
mode = "argv_template"              # Required
argv_template = ["/usr/local/bin/my-nvim-review-launcher", "--request", "{request_path}"]
target_mode = "window"              # Optional: "direct" (default) | "pane" | "window"
```

### Validation Rules (`exit 2` on violation; absent `[review_plugin]` → `exit 3` only when `sheba review` runs)

1. **`[review_plugin]` allowed keys**: `{"mode", "module", "command", "argv_template", "nvim_binary", "target_mode"}`.
2. **Mutual exclusivity**:
   - At most one of `module`, `command`, `argv_template` may be specified.
   - If `mode` is omitted, it defaults to `"lua_module"` **iff** `module` is present and `command`/`argv_template` are absent; an empty `[review_plugin]` table or omitted `mode` with `command`/`argv_template` fails closed with `exit 2`.
   - `mode = "lua_module"` requires `module`, forbids `command` and `argv_template`.
   - `mode = "ex_command"` requires `command`, forbids `module` and `argv_template`.
   - `mode = "argv_template"` requires valid `argv_template`, forbids `module`, `command`, and `nvim_binary`.
3. **`module`**: matches `^[A-Za-z0-9_.-]+$`, length `1..128`, must not start/end with `.`, must not contain `..`.
4. **`command`**: matches `^[A-Z][A-Za-z0-9_]*$`, length `1..64`.
5. **`argv_template`** (strict static validation + trusted-wrapper contract; rejected with `exit 2` during config validation):
   - Must be a list of strings with `len >= 2`, each non-empty and free of NUL or control characters.
   - **`argv_template[0]` (executable)**:
     - Must NOT be `{request_path}` and must NOT contain `{` or `}` or whitespace.
     - Must be either a canonical absolute POSIX path (`startswith("/")`, not `//`, no `..`, no protected segments) OR a bare command name matching `^[A-Za-z0-9._+-]{1,128}$` (no `/`, not `.` or `..`).
     - Must NOT name a POSIX shell or script-interpreter entrypoint that evaluates file operands as code (`sh`, `bash`, `zsh`, `dash`, `fish`, `ksh`, `csh`, `tcsh`, `ash`, `python`, `perl`, `ruby`, `node`, `lua`, `luajit`, `awk`, `gawk`, `sed`, or a versioned Python name matching `python[0-9]+(?:\.[0-9]+)*` in full, checked by basename).
     - At launch time, if `argv_template[0]` is a bare command name, resolve it strictly in the **authorized caller environment's `PATH`** (never the mux server's `PATH`), failing closed with `exit 5` (`HostUnavailableError`) if missing/non-executable, and execute the resolved absolute path via direct `execve`/`posix_spawn` (zero `/bin/sh -c`) in both direct and mux launches.
   - **`{request_path}` placement & trusted-wrapper contract (`index >= 1`)**:
     - `{request_path}` MUST appear at least once at index `>= 1` and ONLY as an exact standalone element (`token == "{request_path}"`). Any substring embedding (e.g., `"--req={request_path}"`) or any unknown `{...}` placeholder fails closed with `exit 2`.
     - `{request_path}` MUST NOT immediately follow known code/command-execution flags (`-c`, `--cmd`, `-e`, `--eval`, `-l`, `-S`, `--source`, or Vim `+...` flags).
     - **Trusted-wrapper responsibility under FR-007**: Because only the configured executable defines the semantics of its own operands (and `host.toml` is strictly owner-only `0600` machine-local configuration, never accepted from untrusted `<worktree>/sheba.toml`), any custom `argv_template` launcher MUST treat the standalone `{request_path}` operand strictly as an inert filesystem data path (e.g., passing it via `SHEBA_REVIEW_REQUEST` / `vim.env` to host-local Neovim, never evaluating it as shell, Lua, or Vimscript source). For standard Neovim plugin hooks where Sheba itself controls the entire fixed invocation, prefer `mode = "lua_module"` or `mode = "ex_command"`.
6. **`target_mode`**: in `{"direct", "pane", "window"}`; defaults to `"direct"`.
7. **Zero secrets**: no token or field may match Sheba's plaintext secret patterns (`exit 2`).

---

## 4. `0700` Runtime Directories & Safe Fallback Contract

### 4.1 Review Runtime Directory (`reviews/`)
- **Primary**: `$XDG_RUNTIME_DIR/sheba/reviews/` when `XDG_RUNTIME_DIR` is set and non-empty.
- **Fallback**: `$XDG_STATE_HOME/sheba/run/reviews/` (where `$XDG_STATE_HOME` defaults to `$HOME/.local/state`) **ONLY** when `XDG_RUNTIME_DIR` is unset or empty (`""`).
- **Fail-closed safety checks (NEVER fall back when explicit `XDG_RUNTIME_DIR` is unsafe)**:
  1. Reject relative paths, `..`, NUL/control chars, protected segments, credential-shaped path components (`safeio.reject_secret_persisted_paths` on the resolved runtime/request/result paths before any write), and any path inside a Git worktree (`safeio.is_inside_any_git_worktree`) → `exit 2`.
  2. When `XDG_RUNTIME_DIR` is set and non-empty: open `XDG_RUNTIME_DIR` itself with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` BEFORE creating `sheba/`, verify `S_ISDIR(st.st_mode)`, `st.st_uid == os.geteuid()`, AND **`stat.S_IMODE(st.st_mode) == 0o700`** (zero group/world bits `mode & 0o077 == 0`) → else fail closed `exit 2` (or `exit 6` on kernel I/O error) with zero writes.
  3. Create/verify each Sheba-owned child component step-by-step relative to parent `dir_fd` (`O_NOFOLLOW`) under `scoped_private_umask()`:
     - Primary path: `sheba/` (`0700`, owner `euid`, non-symlink) → `reviews/` (`0700`, owner `euid`, non-symlink).
     - Fallback path (only when `XDG_RUNTIME_DIR` unset/empty): validate state base is non-Git and canonical, then create/verify `sheba/` (`0700`, owner `euid`, non-symlink) → **`run/` (`0700`, owner `euid`, non-symlink)** → `reviews/` (`0700`, owner `euid`, non-symlink).
     - Any existing component that is a symlink, wrong owner, non-directory, or non-`0700` (`mode & 0o077 != 0`) fails closed with `exit 2` (or `exit 6` on kernel I/O error).
- **Files inside `reviews/`**:
  - `<session_id>.request.json`: atomically written (`temp + fsync + os.replace`), mode `0600`, single link (`st_nlink == 1`).
  - `<session_id>.result.json`: inspected and safe-opened strictly via `safeio.safe_read_bytes_at(dir_fd, name, require_owner=True, required_mode=0o600, max_bytes=MAX_DATA_FILE_BYTES)` (backed by `_regular_file_fd`: `_stat_file_at` + `_check_regular_file` + `O_PATH | O_NOFOLLOW` with fallback + `O_NONBLOCK | O_CLOEXEC` + `fstat` inode pinning, `S_ISREG`, `st_nlink == 1`, `st_uid == os.geteuid()`, mode `0600`), catching `(InvalidInputError, PathError, StateIOError)` as `invalid_review_result` (`exit 6`, preserving `result_path` untouched) and immediately rejecting wrong-owner, wrong-mode (`!= 0600`), FIFOs, dangling symlinks, and hardlinks without blocking.

### 4.2 Internal `_exec` Runtime Directory (`exec/`)
- Uses the exact same verified `0700` runtime base and validation chain (`$XDG_RUNTIME_DIR/sheba/exec/`, fallback `$XDG_STATE_HOME/sheba/run/exec/` only when `XDG_RUNTIME_DIR` is unset/empty, validating `run/` as `0700` non-symlink owner-only) for `0600` per-invocation status records (`exec_<hex32>.status.json`).
- **One-shot Unix control socket path (`sun_path` safety)**:
  - Preferred path: `<exec_dir>/e<hex12>.sock` whenever `len(os.fsencode(path)) <= 100`.
  - Fallback when `<exec_dir>/e<hex12>.sock` exceeds 100 bytes (e.g., long temporary paths containing quotes/`|` in tests): try creating a disposable `0700` owner-only socket parent directory via `tempfile.mkdtemp(prefix="shb-", dir=candidate_tmp)` for `candidate_tmp` in `(tempfile.gettempdir(), "/tmp")`, verifying non-Git placement, `0700`, `st_uid == os.geteuid()`, AND explicitly verifying **`len(os.fsencode(final_sock_path)) <= 100`** on the **final** `<short_dir>/s.sock` pathname (if a candidate still exceeds 100 bytes, `rmdir` it and try the next candidate; if no safe candidate fits `<= 100` bytes, fail closed `exit 2`/`6`).
  - Authenticate connections via peer UID (`SO_PEERCRED` / `LOCAL_PEERCRED`) + 128-bit `invocation_id` + package/interpreter provenance, and unconditionally unlink the socket and `rmdir` `<short_dir>` in a `finally` block.
- Never overlaps `reviews/`, `v1/ledger.json`, `v1/shims.json`, `v1/projections.json`, or `projected/`.
