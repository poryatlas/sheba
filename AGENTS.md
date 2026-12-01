# Repository Guidelines for AI Agents & Contributors

Read [CONTRIBUTING.md](CONTRIBUTING.md) for full workflow details. Authoritative product and milestone specs live in [docs/DESIGN.md](docs/DESIGN.md) and [ROADMAP.md](ROADMAP.md).

## Non-Negotiable Rules

1. **Never develop directly on `main`**:
   - Use a dedicated topic branch (`feat/...`, `fix/...`, `docs/...`, `chore/...`) or an isolated `git worktree`.
   - Never force-push to `main` or rewrite shared history.
2. **Never commit temporary, runtime, or sensitive files**:
   - Keep ad-hoc scripts, local verification prototypes, and scratch outputs out of Git history and releases.
   - Never commit `host.toml`, `auth.json`, `trust.json`, `models-store.json`, `sessions/`, `v1/ledger.json`, `v1/shims.json`, `reviews/*.request.json`, `reviews/*.result.json`, `.env` files, private keys, API tokens, SQLite state, or machine-specific local paths.
3. **Follow Conventional Commits & Valid Author Identity**:
   - Format: `<type>(<scope>): <concise imperative summary>` (e.g., `docs(spec): consolidate design and milestone gates`).
   - Keep commits atomic and scoped to a single logical change.
   - Never commit with placeholder/host-local identities (`root`, `@localhost`, `example.com`) or unintended corporate emails; respect local `sheba.allowedEmailPattern` if configured.
4. **Stay Aligned with Design & Milestone Boundaries**:
   - Follow [docs/DESIGN.md](docs/DESIGN.md) and [ROADMAP.md](ROADMAP.md): 3-tier config & fail-closed visibility first, unmodified native hosts & launch-time shims (`sheba export-bin`) first, zero-secret-open boundaries, safe 3-way drift-protected native writes only within verified write windows, and thin clients (`sheba.nvim`, `MuxAdapter`, `ReviewBridge`) over the CLI core.
5. **Keep Docs Concise & Evidence Honest**:
   - English (`README.md`, `ROADMAP.md`, `docs/DESIGN.md`, `CONTRIBUTING.md`) is authoritative; keep optional [README.zh-CN.md](README.zh-CN.md) aligned when user-facing status or examples change, and do not add intermediate or duplicate translated spec documents.
   - Keep test execution statuses (`PASS` / `FAIL` / `BLOCKED` / `NOT RUN`) separate from capability states (`passed` / `failed` / `unmet` / `unverified`); never let disk state vouch for runtime selection or terminal tests vouch for orchestrator sessions.
