# Research & Technical Decisions: Sheba v0.1 Core Launch

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md) · **Date**: 2026-12-01

## 1. Local Toolchain & Host Environment Findings (Verified Read-Only)

| Tool / Binary | Local Probe Result | Impact on `v0.1` Implementation & Testing |
| --- | --- | --- |
| **Python 3.12+** | `cpython-3.12.14` installed via `uv 0.12.13` (system `/usr/bin/python3` is `3.8.17`) | Package MUST require `>=3.12` in `pyproject.toml`, pin `uv.lock`, and run lint/format/tests via `uv run --frozen --offline` (requiring populated local `uv` cache for offline runs). |
| **Git** | `git version 2.50.0` | Supports `git rev-parse --git-common-dir`, `--git-dir`, `--show-toplevel`, and linked worktree `<common-dir>/worktrees/<name>/gitdir` reverse back-pointers. |
| **OS Syscall Tracer** | `strace 5.18` available | Enables real `L1` dual-layer zero-secret-open verification (in-process Python audit hook inside real CLI subprocess + `strace -f -e trace=file,openat,openat2,execve` with positive controls). |
| **Codex CLI** | `codex-cli 0.172.0` available (`--help`, `app-server --help` inspected read-only) | Confirmed: (1) `app-server` rejects `--profile`; (2) `--enable`/`--disable` toggle `features.<name>` (NOT plugins); (3) plugins use `[plugins."<id>@<marketplace>"].enabled = true\|false` (verified config/override; `disabledPluginIds` alone does not filter capabilities); (4) `codex --version` under non-writable `CODEX_HOME` still reports PATH-alias init failure — so read-only `check`/`doctor` MUST NOT assume `--version` is write-free; (5) `0.172.0` also exposes shared daemon/remote entrypoints (`app-server daemon`, `remote-control`, `exec-server`) that require fail-closed handling. |
| **Pi Coding Agent** | Not on default `PATH` (`pi: command not found`) | `test_pi_v01_launch` accepts a pinned isolated binary path via explicit test env var (`SHEBA_TEST_PI_BIN`). While absent, Pi `L2` logs `BLOCKED` and stays `unverified`, meaning the `v0.1` release gate is **not yet met** (never faked as `PASS`). |

## 2. Key Architecture & Implementation Decisions

### Decision 1: Stdlib-First Python 3.12+ Core & Packaging
- **Decision**: Zero runtime third-party dependencies in `src/sheba/` (stdlib `tomllib`, `json`, `hashlib`, `os`, `stat`, `fcntl`, `subprocess`, `argparse`, `dataclasses`, `pathlib`, `re`, `shlex`, `sys`). Dev dependencies limited to `pytest` and `ruff` pinned in `uv.lock`. Build prebuilt pure-Python wheel via `uv build` and verify offline install (`--offline --no-build`).
- **Rationale**: Minimal `_launch` startup latency, zero runtime supply-chain exposure, matches [Constitution v1.1.0 Principle V](../../.specify/memory/constitution.md#v-headless-stdlib-first-cli-core--thin-clients).
- **Alternatives considered**: `click`/`typer`, `pydantic`, `tomlkit` — rejected to keep `_launch` fast and dependency-free.

### Decision 2: Safe Local Data-File I/O Primitives (`safeio.py`)
- **Decision**: Per-segment relative directory traversal (`os.open(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`), `fstat` ownership/mode checks (`uid == euid`, `0700` private directories and executable shims, `0600` ordinary private files like `host.toml`, `v1/ledger.json`, `v1/shims.json`), regular-file + `st_nlink == 1` enforcement across all local data-file opens under authorized roots (Sheba configs, state files, native mixed configs, read-only trust/managed-policy files), redacted `PathError` (zero raw paths or OS error text), atomic same-dir temp staging + `fsync` + `os.replace`, and non-blocking `fcntl.flock` (`LockBusy` vs. `Conflict`) used **only** by mutating commands. Git directory identity and host executable resolution follow their own explicit verification contracts without exempting data-file reads.
- **Rationale**: Eliminates symlink/hardlink/traversal attacks and guarantees read-only `check`/`doctor` make zero writes and create zero lock files.

### Decision 3: Span-Preserving TOML Editor for `0600` `host.toml` (`tomledit.py`)
- **Decision**: Because Python stdlib `tomllib` is read-only, implement a focused, pure-Python TOML span editor (`src/sheba/tomledit.py`) specifically for `sheba grant` / `sheba grant --revoke` mutations on `host.toml`:
  1. Inside `state.lock`, safe-read raw `host.toml` bytes (`dir_fd` + `O_NOFOLLOW` + `0600`/`uid` check).
  2. Tokenize TOML structure (basic/literal/multi-line strings, comments, CRLF/LF line endings, dotted and quoted table headers `[grants."<clone_id>"]`) to locate ONLY the target grant table byte span (or append cleanly at EOF for a new grant), leaving all comments, quotes, newlines, and unrelated tables byte-for-byte intact.
  3. Re-parse the edited bytes with stdlib `tomllib` and assert the **semantic diff equals ONLY the exact requested grant addition or removal**; any parse error reports redacted `local.line.X.column.Y` (`exit 2`).
  4. Commit via same-dir `0600` temp + `fsync` + `os.replace`.
- **Rationale**: Preserves human-maintained comments and formatting in `host.toml` with zero third-party TOML writer dependencies while guaranteeing exact semantic safety.
- **Alternatives considered**: Full `tomllib` load + custom serializer — rejected because it strips comments and reformats user `host.toml`.

### Decision 4: Copy-Safe Clone & Worktree Identity (`git_identity.py`) — Protecting Original Grants on Re-Grant
- **Decision**: Bind every grant in `host.toml` to `(clone_id, common_dir_realpath, common_dir_dev, common_dir_ino)` plus worktree reverse `gitdir` pointer verification:
  - **Main worktree**: `<worktree>/.git` is a directory matching `common_dir` `(realpath, st_dev, st_ino)`.
  - **Linked worktree**: `<worktree>/.git` points to `<common-dir>/worktrees/<name>` whose reverse `<common-dir>/worktrees/<name>/gitdir` canonically points back to `<worktree>/.git`.
  - **Re-Granting a Copied Main Clone (`cp -a repoA repoB`)**: Because `cp -a` copies `repoA`'s `<common-dir>/sheba-clone-id`, when `sheba grant` runs on a verified standalone main clone whose existing `sheba-clone-id` is already bound in `host.toml` to a **different** `(common_dir_realpath, common_dir_dev, common_dir_ino)`, Sheba MUST allocate a **new `clone_id`**, write it atomically to `repoB`'s `<common-dir>/sheba-clone-id`, and create a fresh `[grants.<new_clone_id>]` — **preserving `repoA`'s original grant and `clone_overrides` untouched**!
  - **Copied Linked Worktree (`cp -a wt1 wt1_copy`)**: Reverse `gitdir` fails -> `exit 4` on both authorization AND `sheba grant`, instructing the user to create a proper registered Git worktree (or standalone clone) first.
- **Rationale**: Prevents `cp -a` grant inheritance AND prevents re-granting a copy from hijacking or clobbering the original clone's grant/overrides.

### Decision 5: Host-Specific Launch Projection & Real Plugin Enable/Disable (`hosts/pi.py`, `hosts/codex.py`)
- **Pi (`hosts/pi.py`)**:
  - Maps resolved profile/model to registered `(provider, remote_model)` and authorized `PI_CODING_AGENT_DIR`; sets `PI_OFFLINE=1` by default (preventing silent startup downloads); preserves caller `--mode rpc`, `-e` extension flags, and T3 session env (`T3_MCP_URL`, `T3_MCP_BEARER_TOKEN`) with zero extra `stdout`.
  - **Single-Plugin Disable**: Because omitting `-e` does NOT disable auto-discovered Pi extensions, when any managed plugin is disabled (or explicit managed plugin selection is active), Pi launch passes `--no-extensions` together with explicit `-e <path>` for every enabled managed/kept extension (plus caller `-e` args), verified at `L2` via a local fixture extension registering a unique command inspected via inference-free RPC `get_state` (model) and `get_commands` (enabled vs. disabled plugin while keeping sibling extensions intact).
- **Codex CLI (`hosts/codex.py`, verified against `0.172.0`)**:
  - **Subcommand Matrix**:
    - Single-session entrypoints (`codex`, `codex exec`, `codex review`): map profile/model via trusted native profile or verified `-c` overrides (`-c model=...`, `-c 'plugins."<id>@<marketplace>".enabled=true|false'`), and parse `-C`/`--cd` + `--` option boundaries to determine exact final `cwd` and arguments before Phase 2 authorization.
    - Shared/reused daemon entrypoints (`codex app-server`, `app-server daemon`, `remote-control`, `exec-server`): NEVER pass `--profile`; default `sheba-codex` uses a verified **`public`-only discovery root** (`hosts.codex.public.codex_home` or Sheba-owned `public` `CODEX_HOME` isolating user root, project discovery, plugins, and resources) AND strips **all** declared `granted-projects` provider + MCP `env_var`s — **even when started from authorized clone A**; explicit `granted-projects` profile fails closed (`exit 4`) before `os.execve` when per-thread workspace gating is absent.
  - **Real Plugin Toggle & Live Same-Instance A/B `L2` Proof**:
    - Plugin enable/disable uses a local fixture marketplace plugin toggling `[plugins."<id>@<marketplace>"].enabled` (verified config/override, NEVER `--enable`/`--disable` feature flags!), observing BOTH reported plugin state and a plugin-provided capability.
    - `test_codex_v01_launch` starts **one live `sheba-codex app-server --stdio`** process from authorized clone A (isolated `HOME`/`XDG`, synthetic private `env_var` in parent env, no network), completes JSON-RPC `initialize`/`initialized`, sends `thread/start(cwd=A)` then `thread/start(cwd=B)` (no model override, no `turn/start`), asserts **identical server PID**, distinct thread IDs, accurate `cwd` and `public` model, uses `config/read` + local plugin/skill listing per `cwd` to confirm `public` markers visible and `private` markers invisible on both A and B, and independently inspects the live child environment confirming the synthetic private `env_var` is absent.

### Decision 6: Side-Effect-Free Version Observation & Real Subprocess `L1` Secret Auditing
- **Decision**:
  - Because `codex --version` can attempt PATH-alias initialization under non-writable `CODEX_HOME`, read-only `check`/`doctor` MUST inspect host versions strictly via proven zero-write metadata reading (e.g., package/binary metadata without invoking write-capable host paths) and report `version: null, status: "unverified"` whenever a write-free version readout is unavailable.
  - In `L1` (`tests/test_secret_boundary.py`), install the Python `sys.addaudithook` inside the **actual CLI subprocess** AND run `strace -f -e trace=file,openat,openat2,execve` on the subprocess bounded up to the successful `execve` handoff to the target host binary (plus positive controls for both layers), asserting `open() == 0` on synthetic canary credentials/sessions AND zero canary leakage across `stdout`, `stderr`, JSON, and exported shims for every `v0.1` command.

### Decision 7: Pre-Diff Credential-Ref Guard, Private Shared-File Fence & Byte-Preserving JSON Edits
- **Decision**:
  - Place the adapter-declared native auth-field credential-reference projection guard (`$VAR` / `${VAR}` full-value allowlist) in a shared pre-diff gate (`src/sheba/policy.py` invoked by both read-only unverified diff previews and write-admitted `sync`/`claim`), BEFORE any diff construction, baseline recording, or write — failing closed (`exit 4`, **zero diff output**) on unexpected plaintext credentials.
  - Enforce the shared/Git-tracked file private write fence before BOTH `create` (Row 3) and `update` (Row 7): if the target is a shared multi-project or Git-tracked file and final `D` transitively references any `granted-projects` item, abort the entire field group (`exit 4`) preserving disk and baseline.
  - Keep strict RFC 8259 byte-preserving JSON span editing in `src/sheba/jsonedit.py` (rejecting JSONC, trailing commas, duplicate keys, non-object roots with `exit 4`) paired with deterministic 11-row `(B, C, D)` decisions, single `state.lock`, interoperable `v1/ledger.json`, and 4-boundary + 3-rule `sheba recover` in `src/sheba/state.py`.
