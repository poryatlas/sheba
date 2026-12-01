# Sheba — Top-Level Design

[README](../README.md) · [Roadmap](../ROADMAP.md) · [Contributing](../CONTRIBUTING.md) · [Security](../SECURITY.md)

---

## 1. Problem, Product Form & Host Boundaries

**Sheba** is a standalone, offline-first **configuration observatory and conditional field-level reconciler** for developers running local Coding Agents (**Pi**, **Codex CLI**, and future hosts) across multiple repositories, Git worktrees, and no-`sudo` workstations — launched from both **direct terminals** and **orchestrators** (such as T3 Code).

### Core Diagnostic Problem
> A developer launches Pi in a terminal and gets Model X, then opens a T3 Code thread in the same worktree and gets Model Y. Sheba explains whether the divergence comes from launch `cwd`, instance root (`PI_CODING_AGENT_DIR` / `CODEX_HOME`), project trust gates, host-managed policy ceilings, explicit CLI/env overrides, or on-disk drift — or abstains honestly when original session evidence is unavailable.

### Product Form & Ownership Boundaries
- **Headless Python 3.12+ CLI (`sheba`)**: Stdlib-first (`tomllib`, pure-Python JSON span editor, `dir_fd` safe I/O), packaged as a prebuilt wheel installable without `sudo` via `uv` (`--no-build`). Zero coupling to Pixi, chezmoi, or multiplexers; no standalone fullscreen TUI.
- **Unmodified Native Hosts**: Hosts and orchestrators keep owning execution, OAuth logins, sessions, package installation, and trust prompts. Sheba never patches host binaries and never treats another tool's trust decision (`mise trust`, `direnv allow`) as a Sheba private-binding `grant`.
- **Native First**: Prefer native host profiles, launch flags, or read-only native command guidance before patching mixed mutable config files.

---

## 2. Inputs, Report Contract & Semantic Exit Codes

### Progressive Inputs (Introduced Only When Needed)
- **`v0.1`–`v0.2` (Zero-Config Native Observation)**: Read only native host configs, trust verdicts, and observable local policy files — zero writes, zero `sheba.toml`, zero state initialization.
- **`v0.3` (Minimal Write Scope)**: Introduce only what safe project model selection requires:
  - `project-team` (`<worktree>/sheba.toml`, in Git): references approved model IDs only; forbidden from declaring endpoints, credentials, headers, executable commands, or arbitrary `native.*`.
  - `host-private` (`$XDG_CONFIG_HOME/sheba/host.toml`, `0600` local-only): declares host instance roots (`pi_instances.<id>.agent_dir`), provider bindings (`base_url`, `allowed_origins`, `env_var`, `visibility` — **defaulting to `"granted-projects"` when omitted**, so ungranted clones fail closed with `exit 4` until explicit `sheba grant`!), and per-clone `grant` records; rejects plaintext API keys.
  - `clone-id`: initialized explicitly in Git `common-dir` on first `sheba grant` so linked worktrees can share clone-level projection grants while field ownership remains bound per worktree.
- **Deferred Layers (`Future`)**: Personal config repos (`base`, `machine-role`), `project-local` overrides, and `check --ci` Repo-Only Isolation Mode are introduced only when demand exists (zero silent fallback whenever an explicit config path is broken -> exit `2`).

### Three-Column Report & Explicit Session Evidence
Every `sheba check [--json]` separates:
1. **`Declared`**: Desired selection from Sheba inputs (`null` in zero-config `v0.1`–`v0.2`).
2. **`On-Disk`**: Resolved native host configuration on disk, including physical target path, effective `cwd`, and known affected instances.
3. **`Runtime Observed`**: Actual entry-specific runtime selection (`passed` / `failed` / `unmet` / `unverified`), separate from **Host-Managed Policy** ceilings (never misclassified as user drift).

Because ordinary `sheba check` cannot inspect a live orchestrator session directly (and never scans session transcripts), original session readouts may be supplied explicitly via **`--evidence -`** (redacted, session-bound host readout). Manual hints are treated as clues, never proof; missing readouts yield `runtime_observed = unverified` with bounded candidate causes (`trust_gate`, `explicit_cli_override`, `cwd_or_instance_mismatch`) and the exact missing evidence.

### Semantic Exit Codes
- `0`: Success (read commands observing single-sided drift still exit `0` with `drifted: true` in `--json`).
- `1`: Reserved for future `sheba check --ci` policy, drift, or missing required evidence failure.
- `2`: Invalid CLI args, schema/unknown key, cross-layer privilege violation, broken explicit config path, insecure `host.toml` mode, or endpoint-lock rejection.
- `3`: Missing or unresolvable required host binding / env reference.
- `4`: Ownership conflict, pending `needs_claim`, post-confirm input change, lock contention (`state.lock` or host lock), unresolved `pending` transaction (also surfaced by ordinary `sheba check`, ignored by future `check --ci`), unsafe target syntax, multi-instance endpoint mismatch, or unverified write window on a write command.
- `5`: Missing or incompatible target host version.
- `6`: Filesystem or internal I/O failure.

---

## 3. Threat Model, Safe Local I/O & Secret Boundaries

### Explicit Threat Model (`v0.1–v0.3`)
`v0.1–v0.3` targets a **single user on a local workstation** controlling their config dir, state dir, and Git worktrees. Project-supplied declarations, paths, and native mixed configs are **untrusted input**. Sheba prevents project privilege escalation, accidental credential/session reads, silent overwrites of hand-edits, concurrent Sheba writer clobbering, and silent baseline advancement after process exit or `SIGKILL`.

**Explicitly out of scope for `v0.1–v0.3`** (never overclaimed; tracked under [ROADMAP Future Hardening](../ROADMAP.md#future--reproduce-project-checks-in-ci)): malicious same-UID concurrent processes tampering mid-operation, mount-namespace/bind-mount spoofing, OS extended ACL enforcement beyond POSIX owner + mode bits (`0600`/`0700` checks do not claim cross-platform zero-ACL proof), indistinguishable kernel inode reuse, network filesystems, host power-loss durability, cross-process cryptographic replay of interrupted confirmations, and cross-worktree automatic takeover.

### Safe Local I/O & Data-Access Rules
Every local read resolves relative to its authorized root (`<worktree>`, `$XDG_CONFIG_HOME/sheba`, `$XDG_STATE_HOME/sheba` [fixed `v1/ledger.json` only], resolved Git `common-dir` [fixed `clone-id` only], host instance root, or host policy dir; future `check --ci` ignores user state and `common-dir`) via Python stdlib `dir_fd`, `O_NOFOLLOW`, and `lstat`/`fstat` — rejecting path escape (`..`), static symlinks, hardlinked targets (`st_nlink > 1`), and non-regular files. `host.toml` enforces `uid == euid` + `0600` inside `0700` `$XDG_CONFIG_HOME/sheba` (exit `2` on violation).

| Data Category | Permitted Read | Write Permitted | Redaction Rule |
| --- | --- | --- | --- |
| **Sheba TOML** (`sheba.toml`, future repo layers) | Safe-open + closed schema validation | Never by `sync` | Show layer, filepath/label, key path, approved IDs. |
| **Host-Private** (`host.toml`, `0600`) | Safe-open + `uid`/`0600` inside `0700` dir | Explicit `grant` / scaffold only | Redacted parse coords (`local.line.X.column.Y`); never echo raw endpoint URLs in public logs or store plaintext keys. |
| **Native Mixed Configs** (`.pi/settings.json`, `models.json`, `config.toml`) | Safe-open; parse declared/known safe keys only | Conditional `FIELDS` writes (`v0.3`) | Whitelist known safe field names; redact unknown values/secrets (zero-secret-file-open is distinct from secrets embedded inside an allowed mixed file). |
| **Trust Metadata** (Pi `trust.json`, Codex `[projects]`) | Prefer redacted host readout; else safe-open extracting target verdict only | **Never** (`RUNTIME`) | Output `trusted` / `untrusted` / `unknown` for current target only. Note Pi may load `AGENTS.md` when untrusted. |
| **Host-Managed Policies** | Safe-open on permitted local policy files | **Never** | Report source, effect, and `unverified` when cloud/MDM policies may exist. |
| **Credentials & Sessions** (`auth.json`, keychains, `sessions/`) | **Zero readable opens (`open() == 0`)** | **Never** (`RUNTIME`) | Report `effective_credential_source = unverified`; never inspect session bodies. |

**Multi-Instance Same-Provider-Name Different-Endpoint Rule**: Two Pi instances in one worktree share `<cwd>/.pi/settings.json` even with distinct global `models.json`. If **any** known affected instance defines provider `P` with endpoint/protocol/env reference A while `host.toml` binds `P` to B — even when all instances request the exact same `(provider, model)` string — preserve external `models.json` untouched and **block** the shared write (`exit 4`).

---

## 4. Evidence Model, Status Vocabularies & Scoped Kill-Switches

Every entry in Sheba's capability truth is keyed atomically by:

```text
Host@Version x Instance x Entry (Terminal / Orchestrator) x Scope & Target x Capability [+ Exclusive Write Window]
```

Two status vocabularies are kept **strictly separate** (never merged):
- **Test Execution Record Status** (per run): `PASS`, `FAIL`, `BLOCKED` (missing prerequisite such as OS tracer or host binary), `NOT RUN`.
- **Capability Evidence State** (per ledger entry): `passed` (current non-invalidated `PASS` at all required tiers), `failed` (blocks graduation), `unmet` (empirically confirmed host lacks the native capability), `unverified` (missing, invalidated, `BLOCKED`, or `NOT RUN` — never green).

### Evidence Ladder (`L0`–`L3`) & Scoped Invalidation
- **`L0`**: Offline deterministic unit/contract tests (schema, provenance, 11-state decisions, JSON span editing, golden cases A1/A2/B).
- **`L1`**: Offline hermetic fault-injection & OS-boundary tests (dual-layer zero-secret-open with Python audit hook + OS tracer + positive control; crash recovery & lock contention).
- **`L2`**: Isolated real-host tests at pinned versions (zero real credentials/inference), recording `disk_state`, `enumerated`, and `selected` separately.
- **`L3`**: Real dual-entry session evidence (terminal vs. orchestrator) and clean cold-install validation. **Lower tiers never vouch for higher tiers; terminal runs never vouch for orchestrator threads.**
- **Scoped Invalidation**: Unavailable OS tracer logs `BLOCKED` and keeps zero-secret-open `unverified` (never `passed` or `unmet`). Docs/translation edits invalidate zero unrelated `L2`/`L3` records; adapter or host-version changes invalidate only affected entries.

### Scoped Kill-Switches
- **H1**: Orchestrator entry always overrides project models via CLI flags or non-worktree `cwd` -> deliver override attribution only; terminal entry keeps independent rating.
- **H2**: Host target lacks positive exclusive write-window proof -> keep target strictly read-only with native host commands; "several quiet days" never admits writes.
- **H3**: Codex native profiles cleanly cover selection -> support native profiles and keep global `config.toml` patching out of scope.
- **H4**: Dogfooding shows repeated manual bypass of `sync` -> freeze write expansion and fix `claim`/`grant`/confirmation UX first.

---

## 5. First-Write & Recovery Contract (Activated in `v0.3`)

Sentinels distinguish `UNOWNED` (no baseline `B`), `MISSING` (absent on disk `C`), `UNDECLARED` (absent in desired `D`), and JSON `null` (existing value; triggers type conflict on string fields). Ownership stores per-JSON-Pointer owner, type, and normalized digest (never full mixed files); commits decide atomically per logical group (`/defaultProvider` + `/defaultModel` in `.pi/settings.json`):

| # | Baseline `B` | Disk `C` | Desired `D` | Field State | Group Verdict | Disk Write | Baseline `B` Update |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `UNOWNED` | `MISSING` | `UNDECLARED` | `ignore` | Allow | No | None |
| 2 | `UNOWNED` | Exists | `UNDECLARED` | `unmanaged` | Allow | No | None |
| 3 | `UNOWNED` | `MISSING` | Declared | `create` | Writable | Yes (`D`) | Set `B = D` after publish |
| 4 | `UNOWNED` | Exists (`C == D`) | Declared | `needs_claim` (matched) | Block `sync` (exit `4`) | No | Only via explicit `claim` (`B = C`) |
| 5 | `UNOWNED` | Exists (`C != D`) | Declared | `needs_claim` (differs) | Block `sync` (exit `4`) | No | Only via explicit `claim` (`B = C`), then replan |
| 6 | Owned (`B`) | `C == B == D` | Declared | `noop` | Allow | **Zero writes** | **Zero writes** |
| 7 | Owned (`B`) | `C == B` | Declared (`D != B`) | `update` | Writable | Yes (`D`) | Advance `B = D` after publish |
| 8 | Owned (`B`) | `C != B` (incl. deleted) | Declared (`D == B`) | `drifted` | Preserve `C` (block sibling write) | No | Keep old `B` (`--accept-current` rejected) |
| 9 | Owned (`B`) | `C == D != B` | Declared | `converged_unrecorded` | Block write until reconciled | No | Explicit `claim --accept-current` sets `B = C` |
| 10 | Owned (`B`) | `C != B`, `C != D` | Declared (`D != B`) | `conflict` | Block group (exit `4`) | No | Keep old `B` |
| 11 | Owned (`B`) | Exists or `MISSING` | `UNDECLARED` | `orphaned` | Preserve `C` (no physical delete) | No | Keep old `B` until explicit `release` |

*Type/Syntax Guard*: JSON `null` or non-string on string fields, parent-child overlap, JSONC, trailing commas, duplicate keys, or non-object roots fail closed (`exit 4`).

### Single-Lock State, Minimal Write & 3-Rule Recovery
- **Canonical State**: One fixed `0700` state dir (`$XDG_STATE_HOME/sheba`) containing one stable `state.lock` (serializing all Sheba mutators) and one `v1/ledger.json` binding worktree root, `git-dir`, relative target path, and last-observed target `(st_dev, st_ino)`. When **no `pending` intent exists**, a replaced target file with a distinct `(st_dev, st_ino)` (even with identical bytes), a moved/copied/recreated worktree, or a lost ledger invalidates the prior claim so the next `sync` returns `needs_claim` (`exit 4`) while preserving target contents untouched.
- **Ledger-Only (`claim`, `claim --accept-current`, `release`)**: Hold `state.lock`, require zero `pending` intent for the target, verify eligibility (`claim`: Row 4/5; `claim --accept-current`: Row 9 only; `release`: explicitly selected local claim without deleting host files), and atomically replace `v1/ledger.json` (`temp + fsync + os.replace`, no `pending`). Confirmations end with the process; if interrupted, run `sheba check` and issue a fresh interactive command.
- **Interactive `sync` (4 Steps)**:
  1. Verify pinned host version, positive exclusive write window, supported file metadata, valid `grant` (when bound `visibility` requires authorization), and all known affected instances' `models.json`; display diff and confirm in TTY (unverified window or unsupported metadata -> read-only native guidance).
  2. Acquire `state.lock`; re-read inputs, grants, affected `models.json`, target, and `v1/ledger.json` (any `pending` or change -> `exit 4`, zero host writes). When every field in the group is `noop` (Row 6), write zero target/ledger bytes.
  3. Stage a same-dir `0600` temp file (`.sheba-tmp-<hash>-<txid>`, `dir_fd` + `O_NOFOLLOW`), write the byte-preserving JSON edit, apply supported mode (`0600` create; preserve safe `<= 0644` on update), `fsync`, and atomically persist minimal `pending` in `v1/ledger.json` (`scope`, worktree identity, parent `(st_dev, st_ino)`, target pre-identity, `pre_digest`, `expected_digest`, `staged_identity`, `temp_name`, `next_fields`).
  4. `os.replace` onto target, then atomically replace `v1/ledger.json` advancing `B` to `next_fields`, updating target `(st_dev, st_ino)` to `staged_identity`, and clearing `pending` (zero `.bak.*` litter).
- **3-Rule `sheba recover`** (inside `state.lock` and verified write window; never rewrites host files or re-grants; unknown `.sheba-tmp-*` files are reported, never bulk-deleted):
  1. **Pre-state match**: Parent `(st_dev, st_ino)` matches `pending` AND target identity + whole-file digest match pre-state (or `MISSING`) -> keep old `B`, unlink `temp_name` only if matching `staged_identity`, clear `pending`, exit `0`.
  2. **Post-state match**: Parent `(st_dev, st_ino)` matches `pending`, target `(st_dev, st_ino)` matches `staged_identity`, AND whole-file digest matches `expected_digest` -> perform Step 4's atomic commit (advance `B`, update target `(st_dev, st_ino)` to `staged_identity`, clear `pending`), exit `0`.
  3. **Any other state** (third digest, missing/recreated parent dir, identical digest with mismatched target `(st_dev, st_ino)`, or unverified window): preserve disk, old `B`, and `pending`, report clearly, exit `4` (remains blocked until operator restores a verifiable pre-state or post-state and re-runs `recover`).
- **Positive Write-Window Admission**: Writes unlock ONLY with empirical host exclusivity proof (cooperating lock or verified host-quiescent window) + a real state-changing `L2` write. Advisory `flock`, two identical reads, user confirmation, or quiet runs never suffice.

---

## 6. Core `pytest` Suites & Target Module Layout

| `pytest` Suite | Tier | Core Observable Assertions | Milestone Gate |
| --- | --- | --- | --- |
| `tests/test_observe.py` | `L0` | **`v0.1`**: zero-config Pi observation (zero init/writes, ignoring any present `host.toml`/`sheba.toml`), Cases A1/A2/B + no-fault control. **`v0.2`**: Codex native precedence & profiles. **`v0.3`**: `sheba.toml`/`host.toml` schema validation, broken explicit config path (`exit 2`), and redacted private parse coords (`local.line.X.column.Y`). | `v0.1`, `v0.2`, `v0.3` |
| `tests/test_secret_boundary.py` | `L1` | Isolated `HOME`/`XDG`, synthetic canaries, Python audit hook + OS tracer (+ positive control): **`v0.1–v0.2`** zero readable opens on credentials/sessions, symlink/hardlink/escape rejection on native inputs, zero leakage; **`v0.3`** adds `0644 host.toml` rejection (`exit 2`) and write-command zero-secret-open. | `v0.1`–`v0.3` |
| `tests/test_decide.py` | `L0` | Parametrized 11-state `(B, C, D)` matrix, sibling drift block, `drifted` rejecting `--accept-current`, type conflicts, omitted `visibility` defaulting to `"granted-projects"` (ungranted clone blocked `exit 4`), revoked `grant`, and dual-instance same-provider different-endpoint block. | `v0.3` |
| `tests/test_json_edit.py` | `L0` | Mixed indentation/CRLF/Unicode/unknown nested keys untouched byte-for-byte outside edited spans; semantic diff equals exact planned keys & values; JSONC/duplicate keys fail closed (`exit 4`). | `v0.3` |
| `tests/test_sync_recover.py` | `L1` | Without `pending`: external same-byte target replacement with new `(st_dev, st_ino)` or lost ledger -> next `sync` returns `needs_claim` (`exit 4`) preserving disk; with `pending`: interrupt across 4 commit boundaries + 3-rule `recover` (incl. recreated parent dir & same-digest new inode halt); unknown `.sheba-tmp-*` preserved; `state.lock` contention; post-confirm change abort. | `v0.3` |
| `tests/test_host_evidence.py` | `L2` | Pinned isolated Pi (`test_pi_observe`, `test_pi_write_window`) & Codex (`test_codex_observe`) recording `disk_state`, `enumerated`, `selected` separately; read-only assertions gate `Observable` while write-window assertions gate **only** that target's `Conditionally Writable`. | `v0.1`–`v0.3` |

### Target Code Layout (Added Starting with `v0.1` Implementation PR)

```text
sheba/
├── pyproject.toml & uv.lock  # Python 3.12+ standalone wheel + locked dev deps
├── src/sheba/
│   ├── types.py              # Report models, evidence statuses, exit codes
│   ├── safeio.py             # dir_fd, O_NOFOLLOW/lstat/fstat guards, atomic replace
│   ├── cli.py                # sheba check [--json] [--evidence -]; v0.3 write subcommands
│   ├── hosts/pi.py           # v0.1 Pi observatory; v0.3 conditional .pi/settings.json write
│   ├── hosts/codex.py        # v0.2 Codex read-only observatory & native profiles
│   └── (v0.3) config.py, policy.py, jsonedit.py, decide.py, state.py
└── tests/                    # Offline L0/L1/L2 pytest suites & synthetic fixtures
```
