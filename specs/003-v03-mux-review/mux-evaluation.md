# Sheba v0.3 Multiplexer Selection Evaluation

**Feature**: `003-v03-mux-review` · **Date**: 2026-12-15 · **Criteria**: [docs/DESIGN.md §5.1](../../docs/DESIGN.md#51-multiplexer-selection-criteria--pluggable-muxadapter) · **Performance Goals**: [plan.md](plan.md#technical-context)

This report records the reproducible headless Linux evaluation comparing **`rex`**, **`tmux`**, **`zellij`**, and **`herdr-core`** (`hc`) across all four selection criteria defined in [docs/DESIGN.md §5.1](../../docs/DESIGN.md#51-multiplexer-selection-criteria--pluggable-muxadapter): **AI operability**, **performance & responsiveness**, **low resource overhead**, and **portability, remote access & no-`sudo` ergonomics**.

---

## 1. Execution Status, Capability State & Observed Environment

Test execution status (`PASS` / `FAIL` / `BLOCKED` / `NOT RUN`) is recorded strictly separately from capability state (`passed` / `failed` / `unmet` / `unverified`). Absent external binaries remain `BLOCKED` / `unverified` and are never coerced to `PASS`.

| Backend | ExecutionStatus | CapabilityState | Observed Versions | Evidence Basis |
| --- | --- | --- | --- | --- |
| `rex` | `PASS` | `passed` | CLI `1.0.1` (`api_revision: 31`, `linux_amd64`); Server `1.0.1` (`api_revision: 31`) | Live isolated local Unix-socket server (`--restore=false`, `--autostart=false`) + `RexAdapter` & raw native runs |
| `tmux` | `PASS` | `passed` | CLI `3.5a`; Server `3.5a` | Live isolated private `-S` server (`-f /dev/null`) + `TmuxAdapter` & raw native runs |
| `zellij` | `BLOCKED` | `unverified` | Not installed on host | Binary absent; reserved `ZellijAdapter` compliance slot verified fail-closed (`exit 5`) at `L0`/`L1` |
| `herdr-core` (`hc`) | `BLOCKED` | `unverified` | Not installed on host | `hc` / `herdr-core` binary absent; no live daemon benchmarks possible |

> **Legacy `herdr 0.9.5` TUI Exclusion**: Although a legacy `herdr 0.9.5` TUI binary is present on this evaluation host, it is a separate interactive TUI product rather than the `herdr-core` (`hc`) headless multiplexer daemon. Legacy `herdr 0.9.5` TUI is explicitly excluded and never substituted as `herdr-core` (`hc`) evidence; `herdr-core` remains `BLOCKED` / `unverified`.

**Sanitized Headless Linux Host Environment** (no `sudo`, no GUI/GPU session, disposable `HOME` and XDG directories with zero writes to real user state):
- **OS / Kernel**: Linux `x86_64`, kernel `5.10.134-17.2.al8.x86_64` (headless SSH environment)
- **Hardware**: 16 vCPUs, 113.9 GiB RAM
- **Runtime & Editor**: Python `3.12.14` (stdlib-only Sheba runtime), `NVIM v0.11.2`

All three Neovim hook modes submitted live reviews through both backends. The tmux tests detached the attached control client while the editor and public wait were active, then verified submission. Rex display detachment was **BLOCKED** / `unverified` independently. The installed Rex `1.0.1` CLI exposes no terminal display attach command, and the native Rex display app is unavailable on this Linux host. [Rex installation and client availability](https://www.superlogical.com/rex/docs/installation)

---

## 2. Criterion 1 · AI Operability Rubric

Evaluation of deterministic, non-interactive CLI/IPC control for creating, targeting, focusing, querying, and closing panes/windows and launching commands without brittle keystroke scraping.

| Backend | Structured JSON IPC | Literal `argv` Execution (`execve`) | Native Wait / Exit Code | Server Identity & Scope Binding | AI Operability Assessment |
| --- | --- | --- | --- | --- | --- |
| `rex` | Native `--json` on `server status`, `ls`, `block ls`, `block inspect`, `run`, `wait` | Local API literal command array or CLI `--shell=none -- <argv...>` | Native `rex wait --json` + `block inspect` | `instance_id` + `session_id` + `block_id` (`window_id`) | **Strong**: richest native metadata and wait/exit semantics; requires private Unix socket admission check (`peer_credentials`) and separate CLI/server `api_revision` pinning. |
| `tmux` | Deterministic custom `-F` format strings (`display-message`, `list-sessions`, `list-panes -s`) | Direct `split-window -- <argv...>` / `new-window -- <argv...>` | Authenticated `_exec` socket notification, verified completion record, and pane liveness monitor | `#{socket_path}:#{pid}` + `#{session_id}` + `#{window_id}` + `#{pane_id}` | **Strong**: ubiquitous, scriptable, zero external dependencies; Sheba's `_exec` wrapper closes the native wait/exit-code gap cleanly without keystroke scraping. |
| `zellij` | `BLOCKED` / `unverified` | `BLOCKED` / `unverified` | `BLOCKED` / `unverified` | `BLOCKED` / `unverified` | Deferred to reserved `ZellijAdapter` compliance slot (`exit 5`) until empirically benchmarked on an installed binary. |
| `herdr-core` | `BLOCKED` / `unverified` | `BLOCKED` / `unverified` | `BLOCKED` / `unverified` | `BLOCKED` / `unverified` | Unverified until `herdr-core` (`hc`) is installed and benchmarked directly. |

---

## 3. Criterion 2 · Performance & Responsiveness

The native and hardened rows use the same isolated headless Linux benchmark, with three pane warm-ups and two editor warm-ups. The measured sample count excludes warm-ups, and p95 is the nearest-rank observation. Native Rex uses `rex run --shell=none --wait` with default block placement. Native tmux uses `split-window` and `wait-for`. The hardened adapters use `run_visible(..., wait=True)` with the default split placement, peer UID authentication, descriptor transfer for the pinned `cwd`, kernel-confirmed `execve`, original-server and completion-record verification, and owned-pane cleanup. [Benchmark script](#7-reproducible-benchmark-methodology--commands)

### 3.1 Warm Pane & Editor Create + Wait + Close Latencies vs. `plan.md` Goals

| Backend | Workload | Samples (`N`) | Median (ms) | p95 (ms) | Min (ms) | Max (ms) | Plan Goal | Goal Comparison |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `rex` | Raw native pane create + wait + close (`/bin/true`) | 15 | 65.94 ms | 80.53 ms | 55.25 ms | 80.53 ms | `< 250 ms` | **Meets** (184.06 ms headroom) |
| `rex` | Raw native editor handoff (`nvim --headless -u NONE -n -i NONE -c q`) | 10 | 63.89 ms | 83.24 ms | 53.75 ms | 83.24 ms | `< 250 ms` | **Meets** (186.11 ms headroom) |
| `rex` | Hardened `MuxAdapter` pane create + wait + close (`/bin/true`) | 15 | 147.89 ms | 179.14 ms | 115.51 ms | 179.14 ms | `< 250 ms` | **Meets** (102.11 ms headroom) |
| `rex` | Hardened `MuxAdapter` editor handoff (`nvim --headless -u NONE -n -i NONE -c q`) | 10 | 154.79 ms | 194.30 ms | 114.89 ms | 194.30 ms | `< 250 ms` | **Meets** (95.21 ms headroom) |
| `tmux` | Raw native pane create + wait + close (`/bin/true`) | 15 | 23.06 ms | 31.68 ms | 19.23 ms | 31.68 ms | `< 100 ms` | **Meets** (76.94 ms headroom) |
| `tmux` | Raw native editor handoff (`nvim --headless -u NONE -n -i NONE -c q`) | 10 | 28.96 ms | 39.94 ms | 23.13 ms | 39.94 ms | `< 100 ms` | **Meets** (71.04 ms headroom) |
| `tmux` | Hardened `MuxAdapter` pane create + wait + close (`/bin/true`) | 15 | 84.70 ms | 92.69 ms | 76.03 ms | 92.69 ms | `< 100 ms` | **Meets** (15.30 ms headroom) |
| `tmux` | Hardened `MuxAdapter` editor handoff (`nvim --headless -u NONE -n -i NONE -c q`) | 10 | 86.95 ms | 96.21 ms | 59.93 ms | 96.21 ms | `< 100 ms` | **Meets** (13.05 ms headroom) |

The detailed latency rows use the Phase 14 run after correcting PATH-selected tmux client handling. The [Phase 25 paired wheel runs](#phase-25-paired-wheel-runs) include the latest results from an ordinary wheel installation. The editor rows use the pane budgets as reference values. The throughput table and historical resource rows use run 3 of the Phase 10 acceptance series. The historical Phase 10 comparisons below each used a fresh Python process and private backend servers. Values are median and p95 in milliseconds. The pane thresholds apply to the median.

| Code and run | Rex median / p95 (ms), goal `< 250 ms` | tmux median / p95 (ms), goal `< 100 ms` | tmux median comparison |
| --- | ---: | ---: | --- |
| Before T056 | 579.03 / 715.64 | 153.77 / 225.24 | **Exceeds** |
| Transport implementation | 149.50 / 180.00 | 95.10 / 117.18 | **Meets** |
| Independent transport acceptance | 156.09 / 187.04 | 105.34 / 130.26 | **Exceeds** |
| Helper optimization before review fixes | 146.43 / 179.41 | 88.11 / 119.48 | **Meets** |
| Protocol records, run 1 | 131.12 / 171.43 | 89.64 / 139.57 | **Meets** |
| Protocol records, run 2 | 143.80 / 177.66 | 105.67 / 182.83 | **Exceeds** |
| Protocol records, run 3 | 146.06 / 172.77 | 76.04 / 102.77 | **Meets** |
| Final run 1 | 155.63 / 172.85 | 84.98 / 115.71 | **Meets** |
| Final run 2 | 159.86 / 180.31 | 88.70 / 104.54 | **Meets** |
| Final run 3 | 146.14 / 173.34 | 76.73 / 102.36 | **Meets** |
| Independent final acceptance | 163.39 / 241.82 | 72.73 / 97.90 | **Meets** |

The first transport run put tmux at 95.10 ms. Independent acceptance on the same transport code measured 105.34 ms, reopening T056. The protocol record optimization reduced fresh `_exec` startup work. Its next three runs included a 105.67 ms tmux median. Batching the native tmux identity and session queries further reduced launch overhead. All three consecutive runs of the combined changes met both pane goals, with verified child exit `0` on every measured run. The benchmark body has SHA-256 `6d4d081786645e1efd8fe304db91f29bd4ba969d1dd12d2495a91ec272eaceb8` and was byte-identical for these runs.

#### Phase 11 warm pane rechecks

The Phase 11 checkout was run five times with the same benchmark body, with three warm-ups and 15 verified `/bin/true` completions per backend on each run. The two matched comparisons alternated Phase 10 and Phase 11 in separate disposable editable installs. The synchronized resource run uses the [current benchmark](#7-reproducible-benchmark-methodology--commands), which retains the warm pane workload and adds active memory sampling later in the run. The full set of observations is shown below.

| Run | Rex median / p95 (ms), goal `< 250 ms` | tmux median / p95 (ms), goal `< 100 ms` | tmux median comparison |
| --- | ---: | ---: | --- |
| Phase 11 checkout 1 | 167.49 / 216.27 | 82.34 / 140.98 | **Meets** |
| Phase 11 checkout 2 | 210.67 / 257.27 | 108.03 / 144.30 | **Exceeds** |
| Phase 11 checkout 3 | 200.66 / 281.37 | 115.16 / 136.31 | **Exceeds** |
| Phase 11 checkout 4 | 172.43 / 229.07 | 77.85 / 114.02 | **Meets** |
| Phase 11 checkout 5 | 144.34 / 172.55 | 107.20 / 126.82 | **Exceeds** |
| Phase 11 synchronized resource run | 153.83 / 208.25 | 118.58 / 188.33 | **Exceeds** |
| Matched comparison 1, Phase 10 | 158.32 / 190.30 | 119.68 / 130.55 | **Exceeds** |
| Matched comparison 1, Phase 11 | 165.59 / 217.73 | 86.22 / 166.51 | **Meets** |
| Matched comparison 2, Phase 10 | 170.30 / 203.27 | 77.90 / 126.20 | **Meets** |
| Matched comparison 2, Phase 11 | 169.74 / 205.21 | 109.47 / 148.73 | **Exceeds** |

Rex met the median target in every Phase 11 run. tmux met it in three of eight Phase 11 runs. Each side of the matched comparison had one run above the target and one below it.

#### T056 acceptance on the integrated Phase 11 code

Each series was declared before it started and used the original benchmark body with the SHA-256 above. Each run started a fresh Python process and fresh private Rex and tmux servers. Each backend ran three pane warm-ups followed by 15 measured `/bin/true` completions. Each completed sample verified child exit `0`. The runs were sequential and separate from heavy tests. Run 3 was selected in advance for the detailed latency table.

| Implementation and run | Execution | Rex median (ms) | Rex p95 (ms) | tmux median (ms) | tmux p95 (ms) | Pane median goals |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Isolated launcher and guarded creation 1 | `PASS` | 151.26 | 248.03 | 82.57 | 97.60 | Both meet |
| Isolated launcher and guarded creation 2 | `PASS` | 153.19 | 225.72 | 82.60 | 119.54 | Both meet |
| Isolated launcher and guarded creation 3 | `PASS` | 164.34 | 212.57 | 106.58 | 134.99 | tmux exceeds |
| Direct metadata before the helper exit fix 1 | `FAIL` | — | — | — | — | Incomplete |
| Direct metadata before the helper exit fix 2 | `FAIL` | — | — | — | — | Incomplete |
| Direct metadata before the helper exit fix 3 | `FAIL` | — | — | — | — | Incomplete |
| Before UTF-8 and wait fixes 1 | `PASS` | 157.96 | 179.98 | 72.62 | 109.51 | Both meet |
| Before UTF-8 and wait fixes 2 | `PASS` | 148.57 | 281.08 | 65.84 | 89.43 | Both meet |
| Before UTF-8 and wait fixes 3 | `PASS` | 174.34 | 202.25 | 94.90 | 123.31 | Both meet |
| After UTF-8 and wait fixes 1 | `PASS` | 144.52 | 167.68 | 63.64 | 90.63 | Both meet |
| After UTF-8 and wait fixes 2 | `PASS` | 148.73 | 196.15 | 82.06 | 93.28 | Both meet |
| After UTF-8 and wait fixes 3 | `PASS` | 147.24 | 174.07 | 68.72 | 88.63 | Both meet |

All three post-review runs met both median thresholds. The smallest margin was 101.27 ms on Rex and 17.94 ms on tmux. The final tmux client preserves UTF-8 session names and socket paths. On a monitor timeout the adapter waits while the helper pane is live, including when the record is visible during its final directory sync. The intermediate direct metadata runs aborted during pane creation. An instrumented reproduction reported `no space for new pane` while the previous helper was still alive in the selected split. After publishing the same synchronized record, the helper now exits directly and releases the notification socket and PTY through process exit.

| Final run | Native Rex median (ms) | Native Rex p95 (ms) | Native tmux median (ms) | Native tmux p95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 1 | 57.48 | 69.05 | 19.88 | 24.06 |
| 2 | 67.36 | 82.67 | 20.22 | 27.40 |
| 3 | 49.64 | 64.19 | 20.18 | 28.65 |

#### Phase 13 warm pane rechecks

Three Linux runs used the benchmark in §7, with three warm-ups and 15 measured pane completions per backend. Only the second run met both median goals. The pre-Phase 13 build in the paired comparison measured 238.38 ms for Rex and 133.58 ms for tmux.

| Phase 13 run | Rex median (ms), goal <250 | tmux median (ms), goal <100 |
| --- | ---: | ---: |
| Initial verification | 288.46 | 117.78 |
| Paired comparison, current build | 215.08 | 79.67 |
| Independent acceptance | 147.04 | 120.01 |

#### Phase 14 warm pane rechecks

The pane workload in §7 was unchanged. Each run started fresh private servers and used three warm-ups and 15 measured completions per backend. The raw tmux workload checked the saved exit code, and the hardened workload verified each `EXITED(0)` result. The measured durations are median / p95 in milliseconds. The three final runs and the independent acceptance run met both median budgets.

| Run | Native Rex | Hardened Rex | Native tmux | Hardened tmux | Pane median goals |
| --- | ---: | ---: | ---: | ---: | --- |
| Baseline | 94.22 / 115.84 | 203.85 / 254.16 | 27.65 / 40.39 | 101.11 / 115.64 | Rex meets, tmux misses |
| Instrumented baseline | 56.03 / 73.15 | 156.47 / 229.84 | 31.95 / 64.98 | 99.58 / 168.07 | Both meet |
| Final 1 | 54.62 / 71.86 | 131.38 / 166.27 | 23.16 / 26.49 | 67.64 / 81.45 | Both meet |
| Final 2 | 50.41 / 71.11 | 138.54 / 178.30 | 20.23 / 27.35 | 51.72 / 80.27 | Both meet |
| Final 3 | 56.47 / 90.48 | 147.02 / 190.54 | 23.06 / 27.43 | 58.78 / 113.78 | Both meet |
| Instrumented final | 61.51 / 73.73 | 163.25 / 193.51 | 23.63 / 31.39 | 72.24 / 97.87 | Both meet |
| Independent acceptance | 74.25 / 138.81 | 157.45 / 230.99 | 22.61 / 24.30 | 90.35 / 113.20 | Both meet |
| After PATH client correction | 65.94 / 80.53 | 147.89 / 179.14 | 23.06 / 31.68 | 84.70 / 92.69 | Both meet |

The separate tmux profiles measured 6.07 ms before and 1.96 ms after for pane creation. The final Linux path uses the admitted tmux socket for the guarded creation after a compatible metadata reply and confirmation that the running server executable matches the caller-selected client. A different executable or an unavailable executable identity sends launch through the selected CLI. The socket path checks the kernel peer PID and verifies the original server identity in the guard. An ambiguous launch reply never triggers a second create. The helper handshake measured 79.43 ms before and 57.48 ms after, including scheduling and startup. The shared helper uses standard-library fixed-field records with one fewer startup import chain. Both backends still authenticate the helper, transfer the pinned `cwd` descriptor, require completed-exec proof, and verify exit and cleanup.

Rex native streaming wait dominated its measured control intervals at 66.60 ms before and 77.08 ms after. Rex kept that wait and its fresh identity and block verification. Host load differed between the baseline and final runs. The pane medians reflect the complete path as observed.

#### Phase 18 warm pane rechecks

On 2026-12-15, the final Linux wheel met the Rex median goal in all three runs and the tmux goal in one of three. The tmux latency goal remains **unmet** for two runs. All measured commands returned the expected exit code. Each run used fresh private servers, three warm-ups and 15 measured `/bin/true` completions per backend and implementation, following the pane workload in §7. Values are median / p95 in milliseconds. The goals apply to the adapter medians.

| Wheel and run | Native Rex | Rex adapter (<250 ms) | Native tmux | tmux adapter (<100 ms) | tmux goal |
| --- | ---: | ---: | ---: | ---: | --- |
| Phase 17 baseline | 52.74 / 88.02 | 188.45 / 243.65 | 26.91 / 32.62 | 64.47 / 119.09 | Meets |
| Phase 18 candidate | 50.79 / 114.99 | 188.23 / 264.66 | 23.46 / 30.62 | 104.74 / 156.52 | Exceeds |
| Pair A, Phase 17 | 62.92 / 146.83 | 176.81 / 239.29 | 26.66 / 38.88 | 55.95 / 142.76 | Meets |
| Pair A, candidate | 48.65 / 136.99 | 205.18 / 275.10 | 26.47 / 31.79 | 85.43 / 146.57 | Meets |
| Pair B, candidate | 59.38 / 120.60 | 176.45 / 274.11 | 26.99 / 31.84 | 101.09 / 156.50 | Exceeds |
| Pair B, Phase 17 | 79.06 / 123.27 | 225.66 / 274.91 | 26.84 / 35.27 | 101.72 / 154.01 | Exceeds |
| Final 1 | 71.61 / 87.70 | 169.29 / 250.78 | 24.89 / 31.24 | 117.51 / 141.47 | Exceeds |
| Final 2 | 80.94 / 113.33 | 185.92 / 264.90 | 27.18 / 30.83 | 100.38 / 130.28 | Exceeds |
| Final 3 | 51.71 / 93.35 | 185.24 / 223.45 | 27.36 / 39.72 | 98.54 / 108.90 | Meets |

The baseline, candidate and paired runs overlapped with regression tests. The three final runs used the reviewed wheel after those tests finished. In a separate instrumented comparison, both Sheba builds with tmux 3.5a used the direct socket for all 15 launches. Median guarded creation took 1.76 ms on Phase 17 and 2.34 ms on Phase 18. Waiting for the Python helper to connect accounted for 74.20 ms and 48.15 ms respectively. The corresponding end-to-end medians were 93.80 ms and 63.43 ms. The profiles show where time was spent in those two runs, but do not establish the cause of the slower uninstrumented samples.

#### Phase 19 warm pane rechecks

The final Linux wheel met both pane median goals in three consecutive runs. All four workloads per run completed successfully with the expected outcomes. Each used private servers, three warm-ups and 15 measured `/bin/true` completions with the pane workload in §7. These timings ran serially without overlapping regression tests. The interpreter was CPython 3.12.14, Rex CLI and server were 1.0.1 / API 31, and tmux CLI and server were 3.5a. Values are median / p95 in milliseconds.

| Wheel and run | Native Rex | Rex adapter (<250 ms) | Native tmux | tmux adapter (<100 ms) | Adapter goals |
| --- | ---: | ---: | ---: | ---: | --- |
| Phase 18 baseline, remeasured | 59.25 / 100.74 | 162.53 / 229.53 | 22.24 / 27.53 | 65.09 / 94.15 | Both meet |
| Final 1 | 60.63 / 81.78 | 175.55 / 203.11 | 23.00 / 30.67 | 75.83 / 120.81 | Both meet |
| Final 2 | 54.95 / 82.28 | 173.98 / 214.63 | 26.34 / 30.66 | 61.41 / 116.55 | Both meet |
| Final 3 | 61.11 / 88.09 | 166.52 / 224.03 | 19.44 / 26.57 | 93.67 / 112.77 | Both meet |

Separate instrumented tmux runs used the direct socket for all 15 measured creations in each build. Each stage below is its own median. The final verification interval is part of the completion interval.

| Stage (ms) | Baseline | Final |
| --- | ---: | ---: |
| Guarded pane creation | 2.25 | 1.71 |
| Handshake before accepting the helper connection | 57.00 | 52.22 |
| Handshake after accept through the verified spawn reply | 2.75 | 9.33 |
| Entire handshake | 59.78 | 61.82 |
| Verified completion | 8.30 | 9.81 |
| Final server verification | 0.98 | 0.61 |
| End-to-end adapter median / p95 | 72.66 / 90.42 | 74.91 / 104.59 |

The helper now opens the validated Unix endpoint and checks the peer UID before loading JSON for the provenance hello. It loads the Linux exec-proof bindings after the authenticated handoff and before the fork. This reduces work before connecting while retaining the same handshake and completed-exec proof. The after-accept interval includes the deferred imports. The profiles include process startup and scheduling, and the measured end-to-end latency varied across runs.

#### Phase 25 paired wheel runs

On Linux with Python 3.12.14, Rex 1.0.1 / API 31, and tmux 3.5a, each pair used two isolated installations of the same wheel with the unmodified §7 workload. The ordinary installation used `uv pip install --offline --no-deps`. The diagnostic installation added `--compile-bytecode`. Measurement order alternated within each series, with fresh private servers and no concurrent test suite. Each row includes three warm-ups and 15 measured pane completions per backend and implementation. The benchmark rejects a cleanup warning during any warm-up or sample. The ordinary installation is the acceptance baseline.

The Phase 24 misses of 120.87 and 139.23 ms motivated the change. Both Phase 25 ordinary control runs met the goal before the optimization. The optimized helper still validates the parent's envelope. The parent parses the helper's hello, startup reply, and completion record. Moving those decoders and the parent's single-frame receiver out of the helper reduces the amount of source compiled at startup on ordinary installations.

The final wheel also preserves package path bytes during the isolated launcher probe and cleans up the listener if the probe is interrupted. The final pairs repeated the same workload after both fixes. Each ordinary and compiled pair used the same wheel, with the compiled installation measured first in pair 2.

Values are median / p95 in milliseconds. The goals apply to the adapter medians.

| Wheel | Install | Pair | Native Rex | Rex adapter (<250 ms) | Native tmux | tmux adapter (<100 ms) | Adapter goals |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Control | Ordinary | 1 | 56.80 / 91.62 | 169.49 / 240.10 | 26.37 / 30.82 | 80.02 / 137.52 | Both meet |
| Control | Compiled | 1 | 55.66 / 102.48 | 161.89 / 253.53 | 26.53 / 35.31 | 58.66 / 67.53 | Both meet |
| Control | Compiled | 2 | 52.96 / 79.82 | 139.48 / 177.32 | 22.97 / 30.76 | 41.68 / 77.02 | Both meet |
| Control | Ordinary | 2 | 58.04 / 101.65 | 187.39 / 218.89 | 30.77 / 47.66 | 94.30 / 117.88 | Both meet |
| Optimized | Ordinary | 1 | 61.60 / 87.82 | 175.77 / 228.38 | 19.19 / 32.50 | 71.17 / 115.72 | Both meet |
| Optimized | Compiled | 1 | 66.41 / 102.13 | 160.39 / 250.52 | 26.42 / 31.03 | 50.49 / 70.25 | Both meet |
| Optimized | Compiled | 2 | 67.62 / 87.02 | 150.12 / 230.86 | 23.33 / 26.91 | 60.12 / 70.37 | Both meet |
| Optimized | Ordinary | 2 | 47.16 / 80.37 | 172.44 / 209.13 | 23.58 / 30.90 | 87.14 / 158.11 | Both meet |
| Optimized | Ordinary | 3 | 75.28 / 137.17 | 182.73 / 245.92 | 22.45 / 38.22 | 85.84 / 114.56 | Both meet |
| Optimized | Compiled | 3 | 76.82 / 149.97 | 164.06 / 357.25 | 23.34 / 32.14 | 70.03 / 82.82 | Both meet |
| Final | Ordinary | 1 | 47.91 / 83.05 | 159.60 / 206.93 | 25.10 / 36.90 | 68.80 / 127.04 | Both meet |
| Final | Compiled | 1 | 57.11 / 96.75 | 144.67 / 206.48 | 22.29 / 26.49 | 67.55 / 88.92 | Both meet |
| Final | Compiled | 2 | 53.98 / 76.93 | 155.26 / 244.95 | 22.09 / 38.34 | 59.27 / 72.13 | Both meet |
| Final | Ordinary | 2 | 68.32 / 94.03 | 163.16 / 199.74 | 23.13 / 30.80 | 94.47 / 172.16 | Both meet |
| Final | Ordinary | 3 | 84.66 / 101.56 | 169.70 / 203.02 | 27.02 / 35.22 | 59.93 / 141.51 | Both meet |
| Final | Compiled | 3 | 67.46 / 86.90 | 162.71 / 196.56 | 22.42 / 26.33 | 67.25 / 80.27 | Both meet |

Instrumented tmux runs used guarded native socket creation on every sample. The accept interval begins when the parent starts waiting for the helper and includes interpreter startup, import work, and scheduling. The connection probes and profiles were separate from the uninstrumented acceptance runs. Values are median / p95 in milliseconds.

| Interval | Control ordinary | Control precompiled | Optimized ordinary | Optimized precompiled |
| --- | ---: | ---: | ---: | ---: |
| Selected server and session | 0.69 / 1.10 | 0.64 / 1.60 | 0.68 / 0.78 | 1.23 / 2.19 |
| Guarded pane creation | 1.80 / 2.98 | 2.16 / 3.45 | 1.84 / 1.91 | 3.02 / 5.50 |
| Handshake wait for helper connection | 67.18 / 101.33 | 39.30 / 49.51 | 71.22 / 84.94 | 42.41 / 62.44 |
| Full handshake | 78.04 / 119.36 | 55.00 / 68.21 | 83.85 / 102.06 | 61.50 / 85.90 |
| Verified completion | 11.31 / 16.36 | 3.96 / 5.81 | 14.05 / 16.18 | 5.53 / 8.88 |
| End-to-end adapter | 93.38 / 136.04 | 62.91 / 80.96 | 102.13 / 122.45 | 77.23 / 101.77 |

The startup-only diagnostic alternated empty interpreter launches and imports of the helper with the same `-B -I -S` flags and an empty environment. It used three warm-ups and 15 samples per case, without starting panes or contacting a helper endpoint. Child CPU time excludes time spent waiting to be scheduled. Elapsed time also includes process launch, scheduling and I/O. Values are median / p95 in milliseconds.

| Wheel | Install | Command | Elapsed | Child CPU |
| --- | --- | --- | ---: | ---: |
| Control | Ordinary | Empty | 19.63 / 35.52 | 13.68 / 15.61 |
| Control | Ordinary | Bootstrap | 76.43 / 92.53 | 57.66 / 61.89 |
| Control | Compiled | Empty | 20.59 / 29.41 | 15.17 / 17.88 |
| Control | Compiled | Bootstrap | 48.08 / 64.25 | 34.98 / 40.27 |
| Optimized | Ordinary | Empty | 12.06 / 26.51 | 11.38 / 16.60 |
| Optimized | Ordinary | Bootstrap | 82.54 / 103.29 | 58.89 / 70.56 |
| Optimized | Compiled | Empty | 21.16 / 27.88 | 14.92 / 18.27 |
| Optimized | Compiled | Bootstrap | 49.62 / 62.74 | 36.01 / 38.76 |

In a separate CPU-time benchmark, compiling the helper's source already in memory took 7.65 / 8.16 ms for the control and 6.59 / 7.28 ms after the change. The benchmark alternated the two source files with three warm-ups and 15 measurements each. The process-level startup diagnostic measured 58.89 ms of median CPU time for the optimized ordinary bootstrap, compared with 57.66 ms for the control.

Both adapters met their median goals in all three final pairs. On the final ordinary installation, tmux medians ranged from 59.93 to 94.47 ms and p95 ranged from 127.04 to 172.16 ms. The earlier instrumented ordinary tmux run exceeded the median goal at 102.13 ms. The isolated compilation result shows a reduction in compilation cost. The measurements do not establish a consistent reduction in total startup CPU time or end-to-end latency.

#### Phase 23 and Phase 24 warm pane rechecks

Phase 23 verified wheel runs and Phase 24 installed-wheel rechecks used the unchanged §7 workload on Linux with CPython 3.12.14, Rex CLI and server 1.0.1 / API 31, and tmux CLI and server 3.5a. Each run used fresh private servers, three warm-ups and 15 measured `/bin/true` completions per backend and implementation. The Phase 24 runs were serial and uninstrumented. All runs below verified the expected exit and owned-pane cleanup. The latency goals apply to the adapter medians. Values are median / p95 in milliseconds.

| Wheel and run | Native Rex | Rex adapter (<250 ms) | Native tmux | tmux adapter (<100 ms) | Adapter goals |
| --- | ---: | ---: | ---: | ---: | --- |
| Phase 23, run 1 | 63.94 / 98.18 | 202.74 / 319.11 | 22.41 / 27.89 | 103.44 / 128.88 | tmux exceeds |
| Phase 23, run 2 | 76.92 / 98.04 | 201.25 / 254.73 | 27.69 / 39.70 | 108.26 / 152.43 | tmux exceeds |
| Phase 23, run 3 | 65.29 / 80.33 | 165.50 / 225.35 | 27.69 / 32.61 | 89.23 / 132.91 | Both meet |
| Phase 24 initial, run 1 | 60.30 / 91.81 | 167.70 / 229.89 | 22.85 / 26.15 | 87.79 / 133.45 | Both meet |
| Phase 24 initial, run 2 | 71.16 / 102.47 | 201.36 / 285.67 | 29.18 / 34.94 | 62.68 / 113.40 | Both meet |
| Phase 24 initial, run 3 | 66.55 / 86.92 | 183.43 / 229.14 | 22.84 / 30.61 | 73.12 / 153.29 | Both meet |
| Phase 24 final, run 1 | 74.41 / 122.44 | 208.55 / 287.62 | 23.52 / 34.79 | 77.95 / 134.25 | Both meet |
| Phase 24 final, run 2 | 86.50 / 116.53 | 215.53 / 363.28 | 27.71 / 35.35 | 120.87 / 148.27 | tmux exceeds |
| Phase 24 final, run 3 | 72.27 / 121.08 | 196.21 / 261.96 | 29.77 / 43.28 | 139.23 / 195.27 | tmux exceeds |
| Phase 24 final, precompiled 1 | 86.79 / 127.22 | 182.60 / 296.73 | 27.40 / 34.03 | 50.15 / 88.57 | Both meet |
| Phase 24 final, precompiled 2 | 76.35 / 100.96 | 163.27 / 218.35 | 26.74 / 38.72 | 70.63 / 92.40 | Both meet |
| Phase 24 final, precompiled 3 | 84.36 / 115.39 | 171.24 / 225.91 | 24.22 / 31.00 | 72.30 / 90.03 | Both meet |

The final wheel includes the Git ref compatibility and socket cleanup retry fixes. With `uv pip install --offline --no-deps`, Rex met its median goal in all three final runs and tmux in one. A separate installation of the same wheel with `--compile-bytecode` compiled 45 Python files at install time. Both adapters met their goals in all three runs on that installation. The two series ran sequentially, so host load could also affect the difference. The ordinary installation still missed the tmux goal twice.

Separate instrumented tmux runs compared the baseline with the initial Phase 24 wheel and used guarded creation over the direct socket for every sample. Each column gives stage medians in milliseconds for 15 completed pane samples. Verified completion includes the final server identity and completion-record checks. Local cleanup includes completion socket shutdown, owned record removal and control socket removal. The healthy panes closed as their helpers exited.

| Stage | Before 1 | Before 2 | Before 3 | Phase 24 profile 1 | Phase 24 profile 2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Guarded pane creation | 2.59 | 2.47 | 2.35 | 1.90 | 2.05 |
| Helper connection | 67.55 | 61.74 | 36.58 | 70.72 | 72.04 |
| Post-accept handshake through spawn acknowledgement | 13.41 | 11.93 | 9.11 | 12.21 | 10.87 |
| Verified completion | 12.46 | 10.44 | 7.54 | 10.23 | 10.06 |
| Local cleanup | 0.32 | 0.31 | 0.30 | 0.26 | 0.24 |
| Parent runtime-path validation | — | — | 1.68 | 0.54 | 0.51 |
| End-to-end | 99.58 | 90.92 | 59.82 | 97.95 | 95.66 |

Waiting for the helper to connect dominated the profiles. The tmux parent reuses the descriptor from private runtime-directory setup to read and clean up the completion record. The socket allocator still performs its own verification. ASCII paths take a shorter validation path while other paths retain the same normalization and checks. The parent runtime-path validation median fell from 1.68 ms in the profile that measured it before the change to 0.51–0.54 ms in the Phase 24 profiles. Helper connection time varied across the profiles.

#### Historical warm pane profiles

A separate instrumented run used three warm-ups and 15 measured `/bin/true` launches per backend. Monotonic intervals partition each parent call from entry to return. Median and nearest-rank p95 are computed independently for each interval. Each pair below is in milliseconds.

| Parent phase | Rex before T056 | Rex transport | Rex final | tmux before T056 | tmux transport | tmux final |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Parent preflight and session selection | 114.54 / 142.07 | 3.79 / 5.32 | 3.23 / 4.90 | 18.59 / 22.43 | 11.20 / 16.94 | 8.45 / 9.45 |
| Pane creation RPC | 57.42 / 96.03 | 4.12 / 7.96 | 3.82 / 5.21 | 4.44 / 5.88 | 3.74 / 5.69 | 4.30 / 6.17 |
| Creation return to handshake entry | 67.54 / 93.44 | 8.95 / 14.53 | 9.25 / 11.88 | 0.05 / 0.23 | 0.04 / 0.05 | 0.04 / 0.06 |
| Handshake entry to envelope send | 9.18 / 48.60 | 56.73 / 103.25 | 45.18 / 72.94 | 87.18 / 106.81 | 66.72 / 101.36 | 45.94 / 69.24 |
| Envelope send to verified startup reply | 3.05 / 4.70 | 2.82 / 3.51 | 2.72 / 4.33 | 3.27 / 4.22 | 2.70 / 5.14 | 2.62 / 3.39 |
| Startup reply to wait entry | 0.07 / 0.17 | 0.11 / 0.14 | 0.10 / 0.30 | 4.48 / 6.87 | 0.01 / 0.01 | 0.01 / 0.04 |
| Wait entry to observed completion | 62.88 / 86.88 | 60.48 / 86.10 | 59.34 / 74.39 | 18.27 / 23.56 | 6.50 / 11.37 | 6.04 / 8.65 |
| Wait verification through cleanup | 235.32 / 301.92 | 14.84 / 19.43 | 13.40 / 16.34 | 11.29 / 17.76 | 4.63 / 6.37 | 5.28 / 6.47 |
| Total | 570.50 / 676.05 | 160.62 / 227.13 | 142.22 / 165.03 | 147.02 / 172.22 | 94.34 / 136.01 | 73.09 / 97.52 |

The Rex adapter uses the server's revision 31 control WebSocket (`/api/control`) on the verified private Unix socket for creation, metadata checks, and cleanup. The installed server publishes version-matched protocol documentation at `/llms.txt` and method schemas at `/api/help`. Launch passes `shell: "none"` and `login: false` with only the trusted helper command. The adapter drops the control subscription during native streaming `rex wait` and reconnects to verify the original server and owned block. The final profile opened 3 authenticated control connections per launch. Identity checks use a fresh peer before accepting an outcome or cleaning up. The 9 control requests took 25.00 / 31.44 ms across the parent request intervals. Native streaming wait took 59.34 / 74.39 ms. Explicitly configured Rex binaries and successful lower-revision negotiations can use bounded CLI control with the same streaming wait semantics. [Rex Server API](https://www.superlogical.com/rex/docs/automate/server-api)

The tmux adapter made four synchronous CLI calls in each final profiled launch, totaling 15.04 / 17.44 ms. The first read-only call includes identity and session metadata. A separate tmux-only stage comparison measured 11.88 ms before the grouped read and 7.92 ms after it for preflight and session selection. The adapter verifies the original server before submitting the scoped launch and again when closure of the authenticated helper socket wakes the parent. It then validates the completion record. Healthy long waits use the bounded pane-liveness monitor on Linux and macOS. The control socket supplies notification without a separate waiter process or helper-side tmux RPCs.

The parent and isolated helper share four fixed-layout protocol records. Using `NamedTuple` removed the `dataclasses` and `inspect` import chain while retaining the field validators and JSON conversions. The installed `_exec` module import profile dropped from 38.05 to 28.18 ms. In a same-day tmux phase comparison, the median from handshake entry to envelope send fell from 68.01 to 47.26 ms. The isolated installed module and source/bootstrap launchers use the same helper.

#### Integrated Phase 11 profiles

Each instrumented run used three warm-ups and 15 measured completions per backend. The table reports independent median and p95 values in milliseconds from successful tmux launches. The final run issued one guarded tmux creation command through the CLI and two metadata queries over fresh authenticated sockets. The guarded command verifies the original tmux PID and socket path on the connection that executes creation. The final metadata query verifies both again before the parent reads the completion record.

| tmux interval | Phase 11 baseline median / p95 | Isolated launcher and guarded creation median / p95 | Final integrated median / p95 |
| --- | ---: | ---: | ---: |
| Preflight identity and session lookup | 3.68 / 7.32 | 4.06 / 7.05 | 0.90 / 1.56 |
| Creation RPC | 4.42 / 7.37 | 5.27 / 9.44 | 5.87 / 9.46 |
| Handshake entry through peer and hello checks | 52.77 / 99.75 | 47.26 / 109.70 | 65.97 / 91.90 |
| Envelope send through verified startup reply | 2.99 / 6.36 | 2.99 / 5.85 | 2.88 / 3.58 |
| Completion wait, original-server check and record validation | 14.23 / 20.20 | 14.24 / 25.34 | 11.21 / 14.85 |
| Whole adapter call | 86.80 / 138.15 | 79.33 / 142.15 | 90.60 / 114.90 |
| tmux CLI subprocesses per pane | 4 | 3 | 1 |

The final profile measured socket query median and p95 of 0.40 / 0.78 ms for identity and sessions, and 0.67 / 2.09 ms for the final identity check. In a separate alternating 30-sample comparison on the same private server, the two direct queries took 0.16 and 0.16 ms at the median. The corresponding CLI calls took 3.61 and 2.91 ms. The final instrumented helper hello was slower than in the baseline profile, and the complete benchmark series above includes the observed variation.

An alternating fresh-process startup probe with an intentionally invalid endpoint measured 70.33 ms median and 93.60 ms p95 for the installed module launcher. The isolated bootstrap without site initialization took 67.02 ms median and 85.28 ms p95. The production bootstrap uses the caller's verified package parent on editable, wheel, and custom-prefix installs. The production-entry OS trace and separate forked-child Python audit cover the same helper.

#### Helper process trace

Five additional samples per backend traced only the installed module helper PID so the target child could still use `PTRACE_TRACEME`. The trace intervals below overlap parent phases. They include tracer overhead and are separate from the acceptance benchmark.

| Helper phase | Rex median / p95 (ms) | tmux median / p95 (ms) |
| --- | ---: | ---: |
| Python exec to control socket connect | 63.09 / 70.66 | 67.42 / 90.61 |
| Connect to target fork | 1.09 / 1.61 | 1.05 / 2.50 |
| Fork to verified exec and detach | 2.03 / 2.90 | 2.06 / 2.97 |
| Detach to target reaped | 0.54 / 0.72 | 0.54 / 0.62 |
| Target reaped through record publication and directory fsync | 6.92 / 8.05 | 6.85 / 8.75 |
| Record fsync to helper process exit | 7.06 / 7.49 | 6.94 / 7.80 |

Every trace shows one target fork and no helper-side backend subprocesses.

### 3.2 High-Volume Streaming Throughput (`200k` Lines)

Measured as end-to-end producer completion wall-clock time while emitting `200,000` × 80-byte lines (~16 MB) inside a `MuxAdapter.run_visible(..., wait=True)` pane/block (`N = 5` runs; scrollback retention count was not separately audited).

| Backend | Workload | Samples (`N`) | Median (ms) | p95 (ms) | Min (ms) | Throughput (lines/s) |
| --- | --- | --- | --- | --- | --- | --- |
| `rex` | `MuxAdapter` 200k-line streaming (`16 MB`) | 5 | 532.18 ms | 604.45 ms | 398.38 ms | 375,814 lines/s |
| `tmux` | `MuxAdapter` 200k-line streaming (`16 MB`) | 5 | 703.81 ms | 826.95 ms | 617.72 ms | 284,167 lines/s |

All five runs on each backend reached verified child exit `0`.

### 3.3 Installed shell completion

Each row measures the installed `sheba completion <shell>` generator from process launch through exit, with three warm-ups and 15 measured launches per shell and installation. The working directory, HOME, and XDG paths were disposable. The standalone runs compared each generated script byte for byte with the baseline. The release tests checked exit `0`, output, and empty stderr. Medians are in milliseconds. **Miss** identifies a median at or above the 30 ms goal.

#### Direct UTF-8 output

The installed launcher emitted the pre-generated scripts directly. All 12 release-test medians and all 12 standalone medians met the goal on Linux. Each cell gives the **release test / standalone** median in milliseconds. The bytecode column indicates whether uv’s Python startup hook had a compiled cache in that installation.

| Installation | Hook bytecode | Bash | Fish | Zsh |
| --- | --- | ---: | ---: | ---: |
| Wheel | Absent | 2.904 / 3.280 | 3.037 / 4.534 | 2.926 / 3.629 |
| Wheel | Present | 3.309 / 3.535 | 3.146 / 5.152 | 3.362 / 4.381 |
| Editable | Absent | 2.734 / 3.358 | 2.874 / 4.984 | 2.689 / 3.843 |
| Editable | Present | 3.336 / 3.779 | 2.740 / 5.151 | 3.123 / 4.964 |

The first static build also met the goal, with release medians of 3.036–5.183 ms and standalone medians of 2.845–5.096 ms. The table reports the fresh installs after correcting file-size-limit handling, case-sensitive dispatch, and the arguments visible to Python startup hooks.

For each of the six installation and shell combinations, the Linux trace showed a single program invocation, writes confined to stdout, and zero reads of Sheba configuration or state. All six outputs matched the baseline bytes. Closed stdout, a broken pipe, a full output device, and a file-size limit produced exit `6`. Separate tests exercised the selected interpreter's hooks and encoding with `SHEBA_COMPLETION_PYTHON=1` or a nonempty `PYTHONIOENCODING`. The table measures the default command.

Each installation passed 22 candidate queries per shell in Bash `4.4.20`, Fish `4.1.2`, and Zsh `5.5.1`. These queries executed the scripts separately from generation timing. The Fish probe used a verified release binary in the disposable tool directory. [Fish 4.1.2 release](https://github.com/fish-shell/fish-shell/releases/tag/4.1.2)

#### Earlier Python startup measurements

| Run | Installation | Bash | Fish | Zsh |
| --- | --- | ---: | ---: | ---: |
| Initial baseline | Editable | 23.86 | 73.59 **Miss** | 38.96 **Miss** |
| Initial baseline | Wheel | 47.38 **Miss** | 82.62 **Miss** | 30.82 **Miss** |
| Paired recheck, baseline | Editable | 25.09 | 27.75 | 19.17 |
| Paired recheck, baseline | Wheel | 27.04 | 26.23 | 25.82 |
| Paired recheck, Phase 14 | Editable | 27.61 | 26.76 | 17.99 |
| Paired recheck, Phase 14 | Wheel | 25.14 | 27.61 | 22.40 |
| Phase 14 independent recheck | Editable | 22.03 | 19.12 | 28.18 |
| Phase 14 independent recheck | Wheel | 18.03 | 25.55 | 30.72 **Miss** |
| Release suite | Editable | 25.05 | 30.36 **Miss** | 19.41 |
| Acceptance A | Editable | 27.06 | 27.76 | 31.47 **Miss** |
| Acceptance A | Wheel | 27.00 | 26.66 | 29.24 |
| Acceptance B | Editable | 31.76 **Miss** | 27.17 | 28.67 |
| Acceptance B | Wheel | 31.47 **Miss** | 26.04 | 18.43 |
| Release recheck | Editable | 27.20 | 28.96 | 31.76 **Miss** |
| Acceptance C | Editable | 29.57 | 29.99 | 24.27 |
| Acceptance C | Wheel | 27.65 | 27.70 | 24.48 |
| Final release recheck | Editable | 22.66 | 29.71 | 21.63 |
| Post-review full site trial | Editable | 37.65 **Miss** | 31.13 **Miss** | 26.44 |
| Post-review full site trial | Wheel | 36.72 **Miss** | 27.30 | 34.00 **Miss** |
| Post-review isolated venv trial | Editable | 17.52 | 18.47 | 21.42 |
| Post-review isolated venv trial | Wheel | 17.65 | 22.28 | 24.63 |
| Post-review guarded startup | Editable | 19.32 | 26.38 | 30.22 **Miss** |
| Post-review guarded startup | Wheel | 26.19 | 28.46 | 30.54 **Miss** |
| Post-review release test | Editable | 28.54 | 30.58 **Miss** | 29.81 |

The initial instrumented process took about 20–25 ms from launch until CPython entered the bootstrap, and 4.60–5.37 ms to import the completion module. Rendering and writing the 9,207-byte Fish script took 0.20–0.27 ms. After packaging the three rendered scripts as static literals, a paired profile measured the Fish import at 3.24 ms before and 1.61 ms after, and emission at 0.175 ms before and 0.031 ms after. The selected interpreter running an empty command took 14.33–16.66 ms in a separate paired diagnostic.

The static scripts produced byte-identical output on both installations with CPython 3.12.14 and uv 0.12.13. The following rows use the same three warm-ups and 15 measured launches per shell. The cache column records whether uv’s `_virtualenv` hook already had compiled bytecode.

| Method | Installation | Hook bytecode | Bash | Fish | Zsh |
| --- | --- | --- | ---: | ---: | ---: |
| Standalone | Wheel | Absent | 17.66 | 28.97 | 27.37 |
| Standalone | Editable | Absent | 27.28 | 28.79 | 27.77 |
| Standalone | Wheel | Present | 25.76 | 24.09 | 22.89 |
| Standalone | Editable | Present | 25.48 | 26.88 | 22.76 |
| Release pytest | Wheel | Absent | 25.81 | 29.13 | 32.08 **Miss** |
| Release pytest | Editable | Absent | 31.28 **Miss** | 26.22 | 20.01 |
| Release pytest | Wheel | Present | 30.75 **Miss** | 18.44 | 18.04 |
| Release pytest | Editable | Present | 29.83 | 21.21 | 24.89 |

All 12 standalone medians met the goal. Three of the 12 release-test medians exceeded it.

The subsequent launcher checked the active uv hook bytecode before reading and compiling the stock source again. In the instrumented cached wheel, Fish spent 0.64 ms of median CPU time verifying the site hook, down from 2.54 ms. The installed command still starts the selected Python interpreter. An empty invocation of that interpreter took 11.83–24.78 ms across the paired cases.

| Method | Installation | Hook bytecode | Bash | Fish | Zsh |
| --- | --- | --- | ---: | ---: | ---: |
| Paired standalone | Wheel | Absent | 47.388 **Miss** | 34.163 **Miss** | 24.618 |
| Paired standalone | Editable | Absent | 26.772 | 30.679 **Miss** | 36.944 **Miss** |
| Paired standalone | Wheel | Present | 28.628 | 30.293 **Miss** | 20.353 |
| Paired standalone | Editable | Present | 27.380 | 26.710 | 33.757 **Miss** |
| Release pytest | Wheel | Absent | 17.395 | 23.713 | 17.703 |
| Release pytest | Editable | Absent | 26.693 | 28.093 | 25.275 |
| Release pytest | Wheel | Present | 26.113 | 17.523 | 24.381 |
| Release pytest | Editable | Present | 37.776 **Miss** | 33.315 **Miss** | 18.087 |

Ten of 12 release-test medians and six of 12 paired standalone medians met the goal on this earlier build. Both release misses occurred on the editable installation with cached bytecode. The functional tests verified custom hook execution, virtual environment selection, normal interpreter shutdown, stream encoding, and write failures.

---

## 4. Criterion 3 · Low Resource Overhead

The benchmark reads `VmRSS` from Linux `/proc/<server_pid>/status` and `Pss` from `/proc/<server_pid>/smaps_rollup`. CPU percentages come from `/proc/<server_pid>/stat` user and system ticks divided by elapsed wall time. Values above 100% reflect CPU use across multiple cores. The idle and quiet rows retain the prior 1 s idle and 2 s loaded quiet observations.

Each backend starts five emitters behind a shared barrier, one per session alongside ten idle panes. Each emitter writes 40 batches of 1,000 80-byte lines into its terminal and records monotonic timestamps around each write and flush. Emitters aim for 6 ms between batches, with staggered starts so the sampler can observe output throughout the burst. The sampler requests a 1 ms pause between pairs of procfs reads. It retains each read independently when its entire interval falls within the span shared by all five emitters and intersects a recorded write and flush. The JSON records the timestamps and a matching emitter and batch index for every retained value.

The active rows report medians of the retained reads. A metric with no readable, overlapping sample is unavailable and appears as `null` with a sample count of zero. The synchronized post-burst rows use one read per metric after all five emitters finish writing and the native launcher calls return. Historical post-burst rows retain the earlier unpaced observations and report CPU over their respective burst procedures.

| Backend | Scenario | RSS (KiB) | PSS (KiB) | CPU (%) | Notes |
| --- | --- | --- | --- | --- | --- |
| `rex` | Idle (`1 session / 1 pane`) | 49,560 | 38,708 | 0.00% | 48.4 MiB RSS and 37.8 MiB PSS |
| `rex` | Loaded quiet (`5 sessions / 10 panes`) | 64,496 | 50,108 | 0.50% | 14.6 MiB more RSS and 11.1 MiB more PSS than idle |
| `rex` | Loaded active (`5 sessions / 10 panes` + 5 emitters) | 124,728 | 90,362 | 131.59% | Median of 44 RSS and 44 PSS samples out of 56 reads per metric. All five emitters shared a 234.18 ms output span. |
| `rex` | Post-burst (same synchronized workload) | 112,712 | 52,797 | — | One read per metric after the burst. |
| `rex` | Post-burst (historical unpaced workload) | 66,820 | 52,024 | 169.70% | Five `rex run --wait` emitters finished in 0.242 s. |
| `tmux` | Idle (`1 session / 1 pane`) | 4,196 | 1,962 | 0.00% | 4.1 MiB RSS and 1.9 MiB PSS |
| `tmux` | Loaded quiet (`5 sessions / 10 panes`) | 5,116 | 2,811 | 0.00% | 0.9 MiB more RSS and 0.8 MiB more PSS than idle |
| `tmux` | Loaded active (`5 sessions / 10 panes` + 5 emitters) | 9,376 | 7,108 | 93.65% | Median of 342 RSS and 342 PSS samples out of 363 reads per metric. All five emitters shared a 470.32 ms output span. |
| `tmux` | Post-burst (same synchronized workload) | 9,376 | 7,109 | — | One read per metric after the burst. |
| `tmux` | Post-burst (historical unpaced workload) | 10,248 | 8,015 | 82.59% | Five `split-window` emitters and `wait-for` finished in 0.617 s. |

Rex used 12.6 times as much RSS and 17.8 times as much PSS as tmux in the earlier quiet `5 sessions / 10 panes` run. In the synchronized run, Rex's active medians were 12,016 KiB RSS and 37,565 KiB PSS above its post-burst read. tmux had the same RSS and a 1 KiB PSS difference. The shared output spans describe the period bounded by the latest first write and earliest last write of the five emitters. The synchronization and write timing apply to resource sampling. The single-pane throughput benchmark still uses continuous output.

---

## 5. Criterion 4 · Portability, Remote Access & No-`sudo` Ergonomics

| Dimension | `rex` (`1.0.1`, `api_revision: 31`) | `tmux` (`3.5a`) | `zellij` / `herdr-core` |
| --- | --- | --- | --- |
| **Headless Linux & Pure-SSH Jumpboxes** | Works headless with private local Unix socket (`--listen unix://... --socket-mode 0600 --restore=false`) and zero GPU/GUI dependencies. | Native gold standard on headless Linux, macOS, BSD, and restricted pure-SSH jumpboxes. | `BLOCKED` / `unverified` |
| **Cross-Device Remote Access** | Built-in client-server / Tailscale-capable architecture (kept 100% user/Rex-owned; Sheba never opens Tailscale credentials or auto-enables Tailscale). | Relies on standard SSH + `tmux attach` (ubiquitous, zero proprietary client required). | `BLOCKED` / `unverified` |
| **No-`sudo` Ergonomics** | Single prebuilt binary; requires private user-owned Unix socket (`0600`) and explicit `--autostart=false` discipline. | Installs easily via system package managers or user prefix without `sudo`; requires read-only socket/dir pre-flight to prevent `tmux -L` auto-creating `tmux-<uid>/`. | `BLOCKED` / `unverified` |
| **Packaging & Maintenance Risk** | Proprietary binary with versioned wire API (`api_revision: 31`); requires pinning CLI & server versions separately. | Mature, open-source, widely pre-installed across developer workstations and CI runners. | `BLOCKED` / `unverified` |

---

## 6. Selection Decision & `v0.3` Architecture Alignment

The empirical evidence confirms the dual first-class architecture locked in [docs/DESIGN.md §5.1](../../docs/DESIGN.md#51-multiplexer-selection-criteria--pluggable-muxadapter):

1. Ship `tmux` as the universal default and pure-SSH baseline. It had the lowest Phase 14 pane latency (23.06 ms native and 84.70 ms hardened after the PATH client correction). It also had the lowest memory footprint in the earlier five-session workload (5.0 MiB RSS quiet and 10.0 MiB RSS after the burst).
2. Ship `rex` as a first-class cross-device backend. It supports local JSON control, literal argv, native streaming wait, and user-owned Tailscale or SSH reattachment. The active five-session emitter procedure finished in 0.242 s. Sheba verifies local Unix-socket admission and the release gate pins CLI and server API revision 31.
3. **Preserve explicit selection (zero silent fallback) and reserve `zellij` (`exit 5`)**: Neither `zellij` nor `herdr-core` (`hc`) was available for live measurement; both remain `BLOCKED` / `unverified` and are deferred from production `v0.3` backends until empirically verified on installed binaries.

---

## 7. Reproducible Benchmark Methodology & Commands

Run the self-contained script from the repository root to reproduce the version observations, native and hardened warm latencies, 200k-line throughput, and idle, quiet, active, and post-burst resource measurements. The script uses disposable `HOME` and `XDG_*` directories, private sockets, and Neovim `-i NONE`. It tears down each server it starts. A missing Rex or tmux binary blocks only that backend's workloads. A missing Neovim binary blocks only the native and hardened editor handoffs on installed backends. Each blocked entry reports `execution_status`, `capability_state`, and `reason`. Version probes run for each installed tool independently. Every adapter warm-up and sample requires both child exit 0 and successful owned-pane cleanup. A cleanup warning aborts the benchmark with the affected workload and `cleanup_failure` code before the run can report successful lifecycle statistics.

```sh
uv run --frozen --offline --no-cache python - <<'PY'
import json
import os
import platform
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sheba import safeio
from sheba.mux.rex import RexAdapter
from sheba.mux.tmux import TmuxAdapter
from sheba.types import RexBackendConfig, TmuxBackendConfig, VisibleRunStatus


def proc_sample(pid: int) -> dict[str, float | int | None]:
    rss_kb = read_kib(pid, "status", "VmRSS")
    pss_kb = read_kib(pid, "smaps_rollup", "Pss")
    fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()
    cpu_s = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    return {"rss_kb": rss_kb, "pss_kb": pss_kb, "cpu_s": cpu_s}


def read_kib(pid: int, filename: str, field: str) -> int | None:
    try:
        with Path(f"/proc/{pid}/{filename}").open(encoding="utf-8") as stream:
            for line in stream:
                if line.startswith(field + ":"):
                    return int(line.split()[1])
    except OSError:
        pass
    return None


def mib(value: int | None, baseline: int | None = 0) -> float | None:
    return (
        round((value - baseline) / 1024.0, 1)
        if value is not None and baseline is not None
        else None
    )


EMITTER = """\
import json
import os
import sys
import time
from pathlib import Path

run, index = Path(sys.argv[1]), int(sys.argv[2])
release = run / "release"
assert os.isatty(1)
(run / f"{index}.ready").touch()
while not release.is_file():
    time.sleep(0.001)
start = int(release.read_text()) + index * 800_000
chunk = (b"a" * 79 + b"\\n") * 1_000
writes = []
for batch in range(40):
    delay = start + batch * 6_000_000 - time.monotonic_ns()
    if delay > 0:
        time.sleep(delay / 1e9)
    before = time.monotonic_ns()
    assert sys.stdout.buffer.write(chunk) == len(chunk)
    sys.stdout.buffer.flush()
    writes.append((before, time.monotonic_ns()))
(run / f"{index}.tmp").write_text(json.dumps(writes))
(run / f"{index}.tmp").rename(run / f"{index}.done")
"""


def measure_active(pid, directory, emitters, env):
    """Capture procfs reads and keep only reads overlapping verified terminal writes."""
    directory.mkdir(mode=0o700)
    script = directory / "emit.py"
    script.write_text(EMITTER, encoding="utf-8")
    progress = [directory / f"{index}.done" for index in range(5)]
    candidates = {"rss": [], "pss": []}
    fields = {"rss": ("status", "VmRSS"), "pss": ("smaps_rollup", "Pss")}
    processes = []
    try:
        for index in range(5):
            command = [sys.executable, str(script), str(directory), str(index)]
            processes.append(
                subprocess.Popen(
                    emitters(index, command),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
        deadline = time.monotonic() + 10
        while not all((directory / f"{index}.ready").is_file() for index in range(5)):
            if time.monotonic() > deadline or any(
                proc.poll() not in (0, None) for proc in processes
            ):
                raise RuntimeError("emitters did not reach the shared start barrier")
            time.sleep(0.001)
        before = proc_sample(pid)
        released = time.monotonic_ns()
        started = released + 20_000_000
        release_tmp = directory / "release.tmp"
        release_tmp.write_text(str(started))
        release_tmp.rename(directory / "release")
        while not all(path.is_file() for path in progress):
            if time.monotonic() > deadline:
                raise RuntimeError("emitters did not finish the output burst")
            for metric, (filename, field) in fields.items():
                first = time.monotonic_ns()
                value = read_kib(pid, filename, field)
                candidates[metric].append((value, first, time.monotonic_ns()))
            time.sleep(0.001)
        for proc in processes:
            if proc.wait(timeout=10) != 0:
                raise RuntimeError("emitter launch or wait failed")
        elapsed_s = (time.monotonic_ns() - released) / 1e9
        after = proc_sample(pid)
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    writes = [json.loads(path.read_text()) for path in progress]
    assert all(len(emitter) == 40 for emitter in writes)
    common_start = max(emitter[0][0] for emitter in writes)
    common_end = min(emitter[-1][1] for emitter in writes)
    assert common_start < common_end
    retained = {}
    for metric, reads in candidates.items():
        samples = []
        for value, first, last in reads:
            if value is None or first < common_start or last > common_end:
                continue
            witness = next(
                (
                    (index, batch)
                    for index, emitter in enumerate(writes)
                    for batch, (write_start, write_end) in enumerate(emitter)
                    if first < write_end and write_start < last
                ),
                None,
            )
            if witness is not None:
                samples.append({"kib": value, "read_ns": [first, last], "write": witness})
        retained[metric] = {
            "attempted": len(reads),
            "readable": sum(value is not None for value, _, _ in reads),
            "n": len(samples),
            "median_kib": statistics.median(sample["kib"] for sample in samples)
            if samples
            else None,
            "samples": samples,
        }
    return {
        "during_output": retained,
        "emitter_write_ns": writes,
        "common_output_ns": [common_start, common_end],
        "post_burst": {"rss_kib": after["rss_kb"], "pss_kib": after["pss_kb"]},
        "common_output_ms": round((common_end - common_start) / 1e6, 2),
        "wall_s": round(elapsed_s, 3),
        "cpu_pct": round((after["cpu_s"] - before["cpu_s"]) / elapsed_s * 100.0, 2),
    }


def measure_visible(adapter, argv, cwd, env, workload, *, warmups, samples):
    timings = []
    for index in range(warmups + samples):
        t0 = time.perf_counter()
        _, result = adapter.run_visible(argv, cwd, wait=True, env=env)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        phase = f"warm-up {index + 1}" if index < warmups else f"sample {index - warmups + 1}"
        if result is not None and result.cleanup_failure is not None:
            raise RuntimeError(f"{workload} {phase}: cleanup_failure={result.cleanup_failure.value}")
        if result is None or result.status is not VisibleRunStatus.EXITED or result.exit_code != 0:
            raise RuntimeError(f"{workload} {phase}: expected child exit 0")
        if index >= warmups:
            timings.append(elapsed_ms)
    return timings


def summarize_ms(samples: list[float]) -> dict[str, float | int]:
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, max(0, int(len(ordered) * 0.95 - 1e-9)))
    return {
        "n": len(ordered),
        "min_ms": round(ordered[0], 2),
        "median_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[p95_idx], 2),
        "max_ms": round(ordered[-1], 2),
    }


def blocked(tool: str) -> dict[str, str]:
    return {
        "execution_status": "BLOCKED",
        "capability_state": "unverified",
        "reason": f"{tool} was not found on PATH",
    }


def benchmark_rex(dirs, env, stream_script, nvim_cmd, versions):
    rex_sock = dirs["run"] / "rex.sock"
    rex_base = ["rex", "--autostart=false", "-S", f"unix://{rex_sock}"]
    rex_srv = subprocess.Popen(
        [
            "rex",
            "server",
            "run",
            "--listen",
            f"unix://{rex_sock}",
            "--socket-mode",
            "0600",
            "--restore=false",
            "--state-dir",
            str(dirs["rex-state"]),
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            probe = subprocess.run(
                [*rex_base, "server", "status", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if probe.returncode == 0:
                rex_status = json.loads(probe.stdout)
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("isolated rex server did not become ready")
        versions["rex_server"] = {
            "rex_version": rex_status["rex_version"],
            "api_revision": rex_status["api_revision"],
        }
        subprocess.run(
            [*rex_base, "new", "bench0", "--shell=none", "--", "/bin/sleep", "300"],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.3)
        r_idle_0 = proc_sample(rex_srv.pid)
        time.sleep(1.0)
        r_idle_1 = proc_sample(rex_srv.pid)

        for _ in range(3):
            subprocess.run(
                [*rex_base, "run", "-s", "bench0", "--shell=none", "--wait", "--", "/bin/true"],
                env=env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        rex_raw_pane: list[float] = []
        for _ in range(15):
            t0 = time.perf_counter()
            subprocess.run(
                [*rex_base, "run", "-s", "bench0", "--shell=none", "--wait", "--", "/bin/true"],
                env=env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            rex_raw_pane.append((time.perf_counter() - t0) * 1000.0)

        if nvim_cmd is not None:
            for _ in range(2):
                subprocess.run(
                    [*rex_base, "run", "-s", "bench0", "--shell=none", "--wait", "--", *nvim_cmd],
                    env=env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            rex_raw_nvim: list[float] = []
            for _ in range(10):
                t0 = time.perf_counter()
                subprocess.run(
                    [*rex_base, "run", "-s", "bench0", "--shell=none", "--wait", "--", *nvim_cmd],
                    env=env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                rex_raw_nvim.append((time.perf_counter() - t0) * 1000.0)

        rex_adapter = RexAdapter(
            config=RexBackendConfig(socket=str(rex_sock), session="bench0"),
            env=env,
            caller_cwd=str(dirs["work"]),
        )
        with safeio.open_pinned_directory(dirs["work"]) as (pinned_work, _):
            rex_mux_pane = measure_visible(
                rex_adapter, ["/bin/true"], pinned_work, env, "rex pane", warmups=3, samples=15,
            )
            if nvim_cmd is not None:
                rex_mux_nvim = measure_visible(
                    rex_adapter, nvim_cmd, pinned_work, env, "rex editor", warmups=2, samples=10,
                )
            rex_stream = measure_visible(
                rex_adapter,
                [sys.executable, str(stream_script), "200"],
                pinned_work,
                env,
                "rex stream",
                warmups=0,
                samples=5,
            )

        subprocess.run(
            [*rex_base, "run", "-s", "bench0", "--shell=none", "--", "/bin/sleep", "300"],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for idx in range(1, 5):
            sname = f"bench{idx}"
            subprocess.run(
                [*rex_base, "new", sname, "--shell=none", "--", "/bin/sleep", "300"],
                env=env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [*rex_base, "run", "-s", sname, "--shell=none", "--", "/bin/sleep", "300"],
                env=env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        time.sleep(0.5)
        r_q0 = proc_sample(rex_srv.pid)
        time.sleep(2.0)
        r_q1 = proc_sample(rex_srv.pid)

        rex_active = measure_active(
            rex_srv.pid,
            dirs["work"] / "rex-output",
            lambda idx, argv: [
                *rex_base,
                "run",
                "-s",
                f"bench{idx}",
                "--shell=none",
                "--wait",
                "--",
                *argv,
            ],
            env,
        )

        return {
            "raw_pane": summarize_ms(rex_raw_pane),
            "raw_nvim": (
                summarize_ms(rex_raw_nvim) if nvim_cmd is not None else blocked("nvim")
            ),
            "mux_pane": summarize_ms(rex_mux_pane),
            "mux_nvim": (
                summarize_ms(rex_mux_nvim) if nvim_cmd is not None else blocked("nvim")
            ),
            "stream_200k": summarize_ms(rex_stream),
            "stream_200k_lines_per_s": round(
                200_000 / (statistics.median(rex_stream) / 1000.0)
            ),
            "idle_1s1p": {
                "rss_kb": r_idle_1["rss_kb"],
                "rss_mib": mib(r_idle_1["rss_kb"]),
                "pss_kb": r_idle_1["pss_kb"],
                "pss_mib": mib(r_idle_1["pss_kb"]),
                "cpu_pct": round((r_idle_1["cpu_s"] - r_idle_0["cpu_s"]) * 100.0, 2),
            },
            "loaded_quiet_5s10p": {
                "rss_kb": r_q1["rss_kb"],
                "rss_mib": mib(r_q1["rss_kb"]),
                "pss_kb": r_q1["pss_kb"],
                "pss_mib": mib(r_q1["pss_kb"]),
                "cpu_pct": round(((r_q1["cpu_s"] - r_q0["cpu_s"]) / 2.0) * 100.0, 2),
                "rss_delta_mib": mib(r_q1["rss_kb"], r_idle_1["rss_kb"]),
                "pss_delta_mib": mib(r_q1["pss_kb"], r_idle_1["pss_kb"]),
            },
            "loaded_active_5s10p": rex_active,
        }
    finally:
        rex_srv.terminate()
        try:
            rex_srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            rex_srv.kill()
            rex_srv.wait()


def benchmark_tmux(dirs, env, stream_script, nvim_cmd, versions):
    tmux_sock = dirs["run"] / "tmux.sock"
    tmux_base = ["tmux", "-S", str(tmux_sock)]
    subprocess.run(
        [
            "tmux",
            "-f",
            "/dev/null",
            "-S",
            str(tmux_sock),
            "new-session",
            "-d",
            "-s",
            "bench0",
            "--",
            "/bin/sleep",
            "300",
        ],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        pid_s, ver_s = (
            subprocess.check_output(
                [*tmux_base, "display-message", "-p", "#{pid}\t#{version}"],
                env=env,
                text=True,
            )
            .strip()
            .split("\t")
        )
        tmux_pid = int(pid_s)
        versions["tmux_server"] = ver_s

        time.sleep(0.3)
        t_idle_0 = proc_sample(tmux_pid)
        time.sleep(1.0)
        t_idle_1 = proc_sample(tmux_pid)

        def tmux_raw_run(tag: str, shell_cmd: str) -> float:
            rc_file = dirs["run"] / f"{tag}.rc"
            t0 = time.perf_counter()
            subprocess.run([*tmux_base, "wait-for", "-L", tag], env=env, timeout=15, check=True)
            try:
                subprocess.run(
                    [
                        *tmux_base,
                        "split-window",
                        "-d",
                        "-t",
                        "bench0",
                        "--",
                        "/bin/sh",
                        "-c",
                        (
                            f"{shell_cmd}; rc=$?; "
                            f"printf '%s' \"$rc\" > {shlex.quote(str(rc_file))}; "
                            f"tmux -S {shlex.quote(str(tmux_sock))} wait-for -U {shlex.quote(tag)}"
                        ),
                    ],
                    env=env,
                    timeout=15,
                    check=True,
                )
                subprocess.run(
                    [*tmux_base, "wait-for", "-L", tag], env=env, timeout=30, check=True
                )
            finally:
                subprocess.run(
                    [*tmux_base, "wait-for", "-U", tag], env=env, timeout=15, check=False
                )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if not rc_file.is_file() or rc_file.read_text(encoding="utf-8").strip() != "0":
                raise RuntimeError(f"tmux raw workload {tag!r} failed")
            return elapsed_ms

        for i in range(3):
            tmux_raw_run(f"wp{i}", "/bin/true")
        tmux_raw_pane = [tmux_raw_run(f"p{i}", "/bin/true") for i in range(15)]

        if nvim_cmd is not None:
            nvim_sh = " ".join(shlex.quote(arg) for arg in nvim_cmd)
            for i in range(2):
                tmux_raw_run(f"wn{i}", nvim_sh)
            tmux_raw_nvim = [tmux_raw_run(f"n{i}", nvim_sh) for i in range(10)]

        tmux_adapter = TmuxAdapter(
            config=TmuxBackendConfig(socket=str(tmux_sock), session="bench0"),
            env=env,
            caller_cwd=str(dirs["work"]),
        )
        with safeio.open_pinned_directory(dirs["work"]) as (pinned_work, _):
            tmux_mux_pane = measure_visible(
                tmux_adapter, ["/bin/true"], pinned_work, env, "tmux pane", warmups=3, samples=15,
            )
            if nvim_cmd is not None:
                tmux_mux_nvim = measure_visible(
                    tmux_adapter, nvim_cmd, pinned_work, env, "tmux editor", warmups=2, samples=10,
                )
            tmux_stream = measure_visible(
                tmux_adapter,
                [sys.executable, str(stream_script), "200"],
                pinned_work,
                env,
                "tmux stream",
                warmups=0,
                samples=5,
            )

        subprocess.run(
            [*tmux_base, "split-window", "-d", "-t", "bench0", "--", "/bin/sleep", "300"],
            env=env,
            timeout=15,
            check=True,
        )
        for idx in range(1, 5):
            sname = f"bench{idx}"
            subprocess.run(
                [*tmux_base, "new-session", "-d", "-s", sname, "--", "/bin/sleep", "300"],
                env=env,
                timeout=15,
                check=True,
            )
            subprocess.run(
                [*tmux_base, "split-window", "-d", "-t", sname, "--", "/bin/sleep", "300"],
                env=env,
                timeout=15,
                check=True,
            )
        time.sleep(0.5)
        t_q0 = proc_sample(tmux_pid)
        time.sleep(2.0)
        t_q1 = proc_sample(tmux_pid)

        tmux_active = measure_active(
            tmux_pid,
            dirs["work"] / "tmux-output",
            lambda idx, argv: [
                *tmux_base,
                "split-window",
                "-d",
                "-t",
                f"bench{idx}",
                "--",
                *argv,
            ],
            env,
        )

        return {
            "raw_pane": summarize_ms(tmux_raw_pane),
            "raw_nvim": (
                summarize_ms(tmux_raw_nvim) if nvim_cmd is not None else blocked("nvim")
            ),
            "mux_pane": summarize_ms(tmux_mux_pane),
            "mux_nvim": (
                summarize_ms(tmux_mux_nvim) if nvim_cmd is not None else blocked("nvim")
            ),
            "stream_200k": summarize_ms(tmux_stream),
            "stream_200k_lines_per_s": round(
                200_000 / (statistics.median(tmux_stream) / 1000.0)
            ),
            "idle_1s1p": {
                "rss_kb": t_idle_1["rss_kb"],
                "rss_mib": mib(t_idle_1["rss_kb"]),
                "pss_kb": t_idle_1["pss_kb"],
                "pss_mib": mib(t_idle_1["pss_kb"]),
                "cpu_pct": round((t_idle_1["cpu_s"] - t_idle_0["cpu_s"]) * 100.0, 2),
            },
            "loaded_quiet_5s10p": {
                "rss_kb": t_q1["rss_kb"],
                "rss_mib": mib(t_q1["rss_kb"]),
                "pss_kb": t_q1["pss_kb"],
                "pss_mib": mib(t_q1["pss_kb"]),
                "cpu_pct": round(((t_q1["cpu_s"] - t_q0["cpu_s"]) / 2.0) * 100.0, 2),
                "rss_delta_mib": mib(t_q1["rss_kb"], t_idle_1["rss_kb"]),
                "pss_delta_mib": mib(t_q1["pss_kb"], t_idle_1["pss_kb"]),
            },
            "loaded_active_5s10p": tmux_active,
        }
    finally:
        subprocess.run(
            [*tmux_base, "kill-server"],
            env=env,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def main() -> None:
    mem_total_kb = next(
        int(line.split()[1])
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines()
        if line.startswith("MemTotal:")
    )
    nvim_cmd = None
    binaries = {
        name: shutil.which(name) is not None
        for name in ("rex", "tmux", "nvim", "zellij", "hc", "herdr-core", "herdr")
    }
    versions = {}

    out: dict[str, object] = {
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
            "kernel_release": platform.release(),
            "cpu_count": os.cpu_count(),
            "mem_total_gib": round(mem_total_kb / (1024 * 1024), 1),
            "python_version": platform.python_version(),
        },
        "binaries": binaries,
        "versions": versions,
    }

    with tempfile.TemporaryDirectory(prefix="sheba-eval-") as root_str:
        root = Path(root_str)
        dirs = {
            name: root / name
            for name in ("home", "config", "data", "state", "cache", "run", "work", "rex-state")
        }
        for path in dirs.values():
            path.mkdir(mode=0o700, parents=True)
        (dirs["config"] / "sheba").mkdir(mode=0o700)

        stream_script = dirs["work"] / "emit_lines.py"
        stream_script.write_text(
            "import sys\n"
            "blocks = int(sys.argv[1])\n"
            "chunk = ('a' * 79 + '\\n') * 1000\n"
            "write = sys.stdout.write\n"
            "for _ in range(blocks):\n"
            "    write(chunk)\n"
            "sys.stdout.flush()\n",
            encoding="utf-8",
        )

        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(dirs["home"]),
            "XDG_CONFIG_HOME": str(dirs["config"]),
            "XDG_DATA_HOME": str(dirs["data"]),
            "XDG_STATE_HOME": str(dirs["state"]),
            "XDG_CACHE_HOME": str(dirs["cache"]),
            "XDG_RUNTIME_DIR": str(dirs["run"]),
            "LC_ALL": "C.UTF-8",
            "TERM": "xterm-256color",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }

        if binaries["rex"]:
            rex_cli = json.loads(
                subprocess.check_output(["rex", "version", "--json"], env=env, text=True)
            )
            versions["rex_cli"] = {
                "rex_version": rex_cli["rex_version"],
                "api_revision": rex_cli["api_revision"],
                "platform": rex_cli["platform"],
            }
        if binaries["tmux"]:
            versions["tmux_cli"] = subprocess.check_output(
                ["tmux", "-V"], env=env, text=True
            ).strip()
        if binaries["nvim"]:
            versions["nvim"] = (
                subprocess.check_output(["nvim", "--version"], env=env, text=True)
                .splitlines()[0]
                .strip()
            )
            nvim_cmd = ["nvim", "--headless", "-u", "NONE", "-n", "-i", "NONE", "-c", "q"]

        for backend, benchmark in (("rex", benchmark_rex), ("tmux", benchmark_tmux)):
            out[backend] = (
                benchmark(dirs, env, stream_script, nvim_cmd, versions)
                if binaries[backend]
                else blocked(backend)
            )

    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
PY
```

To verify the full `v0.3` `MuxAdapter`, `ReviewBridge v1`, and dual-layer secret-boundary test gates:

```sh
uv run --frozen --offline pytest -q tests/test_mux_review.py tests/test_secret_boundary.py
```
