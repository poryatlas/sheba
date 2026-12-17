# Quickstart & Validation Guide (`003-v03-mux-review`)

**Feature**: `003-v03-mux-review` | **Date**: 2026-12-10 | **Spec**: [spec.md](spec.md)

This guide defines the reproducible, fully isolated local and CI validation scenarios proving `v0.3` `MuxAdapter`, `ReviewBridge v1`, zero-secret-open boundaries (covering both CLI and server-launched `_exec` helpers), and the multiplexer selection evaluation end-to-end without touching real user `$HOME` or sockets.

---

## 1. Prerequisites

- Python 3.12+ with locked offline `uv` environment (`uv run --frozen --offline ...`)
- For full local `L2` release-gate validation (no `sudo` required):
  - `rex` (locally verified `1.0.1`, `api_revision: 31`)
  - `tmux` (locally verified `3.5a`)
  - `nvim` (`0.10+`, locally verified `0.11.2`; CI installs Neovim `stable` — `L2` evidence dynamically records observed binary versions)
  - `strace` (for dual-layer OS-tracer secret-boundary audit on both CLI and disposable mux servers)
- Missing external binaries (`rex`, `tmux`, `nvim`, `zellij`, `herdr-core`, or `strace`) MUST emit `ExecutionStatus.BLOCKED` / `CapabilityState.UNVERIFIED` and never fake `PASS`.

---

## 2. Offline `L0` / `L1` Verification, Config Check & Repo Hygiene

```sh
# 1. Lint, format, and repository hygiene/link/secret scan
uv run --frozen --offline ruff format --check .
uv run --frozen --offline ruff check .
uv run --no-project --locked --no-build --script .github/scripts/verify_repo.py

# 2. Core v0.3 exit-gate suites (L0/L1/L2 + dual-layer CLI & server-launched _exec secret boundary)
uv run --frozen --offline pytest -q tests/test_mux_review.py tests/test_secret_boundary.py

# 3. Full regression check (preserving v0.1 and v0.2 behavior)
uv run --frozen --offline pytest -q
```

---

## 3. Isolated `L2` Smoke Scenarios (Disposable Env, Zero User Home Writes)

### 3.0 Disposable Environment & Teardown Harness
Initialize a clean isolated sandbox before running any manual smoke scenario below (all temporary servers and directories are cleaned up automatically on exit):

```sh
set -eu
SANDBOX="$(mktemp -d /tmp/sheba-v03-smoke.XXXXXX)"
REX_PID=""
cleanup() {
  [ -n "$REX_PID" ] && kill "$REX_PID" 2>/dev/null || true
  [ -S "$SANDBOX/run/tmux.sock" ] && tmux -S "$SANDBOX/run/tmux.sock" kill-server 2>/dev/null || true
  rm -rf "$SANDBOX"
}
trap cleanup EXIT

export HOME="$SANDBOX/home"
export XDG_CONFIG_HOME="$SANDBOX/config"
export XDG_DATA_HOME="$SANDBOX/data"
export XDG_STATE_HOME="$SANDBOX/state"
export XDG_CACHE_HOME="$SANDBOX/cache"
export XDG_RUNTIME_DIR="$SANDBOX/run"
unset SHEBA_HOST_CONFIG SHEBA_GLOBAL_CONFIG SHEBA_GLOBAL_DIR REX_SERVER REX_BLOCK TMUX TMUX_PANE
mkdir -m 0700 -p "$HOME" "$XDG_CONFIG_HOME/sheba" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME" "$XDG_RUNTIME_DIR"

# Helper running smoke Git commands under a strictly allowlisted env (zero ambient GIT_TRACE2_EVENT, GIT_TEMPLATE_DIR, GIT_DIR, etc.)
smoke_git() {
  env -i PATH="$PATH" LC_ALL=C HOME="$HOME" \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null \
    GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1 \
    git "$@"
}

# Record observed local tool versions dynamically (v0.3 release gate T037 asserts declared rex CLI & server pin 1.0.1 / api_revision 31)
nvim --version | head -n 1 || true
tmux -V || true
rex version --json || true

# Create a clean fresh ungranted Git repository for success scenarios AND a separate disposable negative-test repo
REPO="$SANDBOX/repo"
BAD_REPO="$SANDBOX/bad-repo"
for r in "$REPO" "$BAD_REPO"; do
  smoke_git init -q -b main --template= "$r"
  printf 'line1\nline2\n' > "$r/sample.txt"
  smoke_git -C "$r" add sample.txt
  smoke_git -C "$r" -c user.name=Test -c user.email=test@example.invalid commit -q -m "init"
done
```

### 3.1 Invalid Machine/Project Config & Copy-Safe Identity Preflight (`sheba check` / `sheba doctor`)
1. Write `[mux]` or `[review_plugin]` into **`$BAD_REPO/sheba.toml`** (leaving `$REPO` untouched for `§3.2`–`§3.4`!) → `sheba check --cwd "$BAD_REPO" --json` (or `sheba doctor`) MUST fail closed with **`exit 2`**.
2. Temporarily write unknown keys, remote `[mux.rex].socket = "tcp://127.0.0.1:9999"`, conflicting `[review_plugin]` fields, or `argv_template = ["/bin/sh", "-c", "{request_path}"]` into `0600` `$XDG_CONFIG_HOME/sheba/host.toml` → `sheba check --cwd "$REPO" --json` MUST fail closed with **`exit 2`**; then remove the temporary invalid `host.toml` before proceeding.
3. Create a valid linked worktree `smoke_git -C "$REPO" worktree add -q "$SANDBOX/wt1" -b wt1`, then copy it (`cp -a "$SANDBOX/wt1" "$SANDBOX/wt1_copy"`):
   - `$REPO` (fresh ungranted clone) and `$SANDBOX/wt1` (valid registered linked worktree) are permitted across `sheba mux status|open|run` and `sheba review`.
   - `$SANDBOX/wt1_copy` (broken reverse `gitdir` pointer) MUST fail closed with **`exit 4`** across ALL four public commands (`status`, `open`, `run`, `review`).

### 3.2 Isolated `rex` + `sheba mux` Lifecycle & Synthetic Marker Audit
1. Start a disposable foreground `rex` server with a synthetic server-only secret marker (`CORP_SECRET_KEY=MARKER_SERVER_ENV`) in its environment:
   ```sh
   mkdir -m 0700 -p "$SANDBOX/rex-state"
   CORP_SECRET_KEY="MARKER_SERVER_ENV" \
     rex server run --listen "unix://$SANDBOX/run/rex.sock" --socket-mode 0600 \
       --restore=false --state-dir "$SANDBOX/rex-state" >/dev/null 2>&1 &
   REX_PID=$!
   # Wait until the isolated Rex server accepts status RPCs before creating the session
   ready=0
   for _ in $(seq 1 50); do
     if rex --autostart=false -S "unix://$SANDBOX/run/rex.sock" server status --json >/dev/null 2>&1; then
       ready=1
       break
     fi
     sleep 0.1
   done
   [ "$ready" -eq 1 ] || { echo "rex server failed to start" >&2; exit 1; }
   rex --autostart=false -S "unix://$SANDBOX/run/rex.sock" new work --shell=none -- /bin/sleep 300
   ```
2. Generate `0600` `$XDG_CONFIG_HOME/sheba/host.toml` with expanded canonical absolute paths (never literal `$SANDBOX` strings, since interpolation is rejected with `exit 2`) and a schema-valid `granted-projects` provider:
   ```sh
   cat <<EOF > "$XDG_CONFIG_HOME/sheba/host.toml"
   schema_version = 1

   [mux]
   backend = "rex"

   [mux.rex]
   socket = "$SANDBOX/run/rex.sock"
   session = "work"

   [providers.corp]
   protocol = "openai-compatible"
   auth_kind = "api-key"
   env_var = "CORP_SECRET_KEY"
   visibility = "granted-projects"
   hosts = ["codex"]
   EOF
   chmod 0600 "$XDG_CONFIG_HOME/sheba/host.toml"
   ```
3. Verify:
   - `sheba mux status --cwd "$REPO" --json` exits `0`, prints `versions.cli_version`, `versions.server_version`, `versions.cli_api_revision`, `versions.server_api_revision`, `transport_verified: true`, `tailscale_state: "disabled"`, zero scrollback.
   - `sheba mux run --cwd "$REPO" --wait --json -- /bin/sh -c 'exit 4'` exits **`0`** with `outcome.status == "exited"`, `outcome.exit_code == 4`.
   - `sheba mux run --cwd "$REPO" --wait --json -- /bin/sh -c 'exit 127'` exits **`0`** with `outcome.status == "exited"`, `outcome.exit_code == 127`.
   - `sheba mux run --cwd "$REPO" --wait --json -- /nonexistent/bin` exits **`5`** with `stdout` JSON `outcome.status == "spawn_failed"` AND redacted error JSON on `stderr`.
   - `sheba mux run --cwd "$REPO" --wait --json -- "echo hi; touch $SANDBOX/pwn"` exits **`5`** (`stdout` `outcome.status == "spawn_failed"`) and `$SANDBOX/pwn` does not exist.
   - **Three-marker isolation & live Rex metadata check (synchronized before block close)**: Launch with `CALLER_ONLY_NONSECRET=keep-me` and `CORP_SECRET_KEY=MARKER_CALLER_ENV` in caller env, passing `"MARKER_CALLER_ARGV"` in target `argv` inside ungranted `$REPO`, where the target waits on a sentinel file `$SANDBOX/release`:
     - While the block is **still live** (before touching `$SANDBOX/release`), assert the expected `block_id` IS present in `rex --autostart=false -S "unix://$SANDBOX/run/rex.sock" block ls -s work --json` and `rex --autostart=false -S "unix://$SANDBOX/run/rex.sock" block inspect -s work <block_id> --json`, and confirm ALL THREE markers (`MARKER_CALLER_ARGV`, `MARKER_CALLER_ENV`, `MARKER_SERVER_ENV`) are absent from that live block's persisted Rex command metadata!
     - Touch `$SANDBOX/release`, confirm child saw `CALLER_ONLY_NONSECRET == "keep-me"`, `REX_BLOCK` set, and `CORP_SECRET_KEY` absent (neither `MARKER_CALLER_ENV` nor `MARKER_SERVER_ENV`), and confirm post-wait cleanup closed the verified block.
   - Killing the `rex` server mid-wait exits **`6`** with `stdout` JSON `outcome.status == "server_disconnected"` AND redacted error JSON on `stderr` (and does not touch a replacement server if restarted on the same socket path).
   - `sheba mux status --cwd "$REPO" --backend zellij --json` exits **`5`** with zero silent fallback.

### 3.3 Isolated `tmux` + `sheba mux` Lifecycle & Cursor Verification
1. Start an isolated tmux server with `CORP_SECRET_KEY=MARKER_SERVER_ENV` in the server env and `remain-on-exit off`:
   ```sh
   CORP_SECRET_KEY="MARKER_SERVER_ENV" \
     tmux -f /dev/null -S "$SANDBOX/run/tmux.sock" new-session -d -s work -- /bin/sleep 300
   ```
2. Generate `0600 host.toml` with expanded `[mux] backend = "tmux"` and `[mux.tmux] socket = "$SANDBOX/run/tmux.sock"` (plus `session = "work"` and `[providers.corp]`).
3. Verify:
   - `sheba mux status --cwd "$REPO" --json` exits `0` with metadata-only output (`versions.cli_version`, `versions.server_version`, zero `capture-pane`).
   - `sheba mux run --cwd "$REPO" --wait --json -- /bin/sh -c 'exit 1'` exits **`0`** with `outcome.status == "exited"`, `outcome.exit_code == 1`, while `remain-on-exit` stays `off`.
   - `sheba mux run --cwd "$REPO" --wait --json -- /bin/sh -c 'exit 127'` exits **`0`** with `outcome.exit_code == 127`, distinct from `/nonexistent/bin` (`exit 5`, `spawn_failed`).
   - Single-arg `"echo hi; touch $SANDBOX/pwn"` exits **`5`** (`spawn_failed`) with zero `/bin/sh -c` execution.
   - `sheba mux open --cwd "$REPO" --json -- "sample.txt:2"` (both with and without `[review_plugin]` configured) opens host-local Neovim at canonical `$REPO/sample.txt` line `2`, col `1` (verified via Neovim buffer/cursor probe, also tested on a filename containing spaces, quotes, and `|`).
   - `sheba mux run --cwd "$REPO" --window --no-focus --wait --json -- /bin/sh -c 'exit 0'` exits **`0`** (verifying `list-panes -s` observes unfocused windows without false `closed_externally`).
   - Killing the pane externally before `_exec` finishes returns promptly with **`6`** (`closed_externally`) if the original tmux server survives. Killing `_exec` under `remain-on-exit on` returns **`6`** (`indeterminate`). Killing the server returns **`6`** (`server_disconnected`). The authenticated socket and bounded liveness checks make each failure observable without an overall wait timeout.

### 3.4 `ReviewBridge v1` Headless & PTY Neovim Round-Trips
1. Set `XDG_RUNTIME_DIR` to a `0700` directory whose path contains spaces, single/double quotes, and `|` (e.g., `$SANDBOX/dir'with"quotes|and|pipes` with `chmod 0700`). Also verify loose-mode `0755` `XDG_RUNTIME_DIR` fails closed with **`exit 2`** and zero writes (never silently falling back).
2. Configure `[review_plugin]` in `0600 host.toml` and exercise all three modes (`lua_module`, `ex_command`, and an executable wrapper fixture for `argv_template` that reads `--request {request_path}` and actually invokes the plugin/writes a valid result):
   - **Submitted round-trip**: plugin reads `SHEBA_REVIEW_REQUEST` (or `--request`), atomically writes valid `0600` `ReviewResult v1` to `result_path`, and exits `0` → `sheba review --cwd "$REPO" --wait --json` exits `0`, prints validated `ReviewResult v1`, and cleans up owned request/result files.
   - **Clean close without result**: plugin exits `0` without creating `result_path` → exits `0` with `{"schema_version": 1, "session_id": "...", "status": "cancelled", "reason": "closed_without_result", "summary": null, "comments": []}`.
   - **Non-zero editor exit**: plugin exits `1` (whether or not `result_path` exists) → exits **`6`** without returning `0` and without fabricating `closed_without_result`.
   - **Invalid / unsafe result**: wrong mode (`0644` instead of `0600`), wrong owner, FIFO / named pipe with no writer (must fail immediately with zero hang!), corrupt JSON, duplicate keys, boolean `true` for line number, secret pattern in `summary`/`body`, unknown key, mismatched `session_id`, symlink (including **dangling symlink**!), hardlink, or `../escape` comment path → exits **`6`** without deleting the unverified target.
   - **Missing plugin binding**: omit `[review_plugin]` → `sheba review --cwd "$REPO"` exits **`3`** with zero request files written.
   - **Direct-mode env scrubbing**: verify `CORP_SECRET_KEY` is scrubbed in default `direct` Neovim mode just as in `rex` and `tmux` mux modes.

### 3.5 Static Completion & Bundled `ai-diff-review` Skill

The installed launcher emits UTF-8 scripts directly. To run the selected Python interpreter’s startup and exit hooks, use `SHEBA_COMPLETION_PYTHON=1 sheba completion fish`. The same setting works for Bash and Zsh.

```sh
sheba completion zsh | grep -E 'mux|review'
sheba completion bash | grep -E 'mux|review'
sheba completion fish | grep -E 'mux|review'
```

Verify that script generation creates no files or locks and opens no Sheba configuration, state, or credentials. Check that the `mux` subcommands are exactly `status`, `open`, and `run` and that scripts omit private names and helpers. Verify that `skills/ai-diff-review/SKILL.md` passes safe skill collection with `LICENSE` preserved.

---

## 4. Multiplexer Selection Evaluation Validation

During implementation, execute the reproducible benchmark procedure documented in `specs/003-v03-mux-review/mux-evaluation.md` across locally installed `rex` and `tmux` (recording observed versions dynamically, and honestly recording absent `zellij` and `herdr-core` as `BLOCKED`/`unverified`), link `mux-evaluation.md` from `ROADMAP.md`, and verify `.github/scripts/verify_repo.py` passes cleanly.
