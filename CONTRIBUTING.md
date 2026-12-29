# Contributing to Sheba

[Back to README](README.md) · [Design](docs/DESIGN.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md)

Thank you for contributing to Sheba! This guide defines our branch workflow, identity hygiene, secret/temp-file guardrails, commit rules, and verification standards.

---

## 1. Enable Local Guardrails

After cloning, enable the repository's zero-dependency POSIX Git hooks once:

```sh
git config --local core.hooksPath .githooks
```

The hooks automatically check:
- No accidental direct commits to `main` (explicit override `SHEBA_ALLOW_MAIN=1` for rare maintainer actions only).
- Valid author & committer identity (blocks empty/placeholder/host-local emails; optionally enforces local `sheba.allowedEmailPattern`).
- Zero whitespace errors or merge conflict markers (`git diff --cached --check`).
- Zero staged temp, runtime, private, or credential files (`host.toml`, `auth.json`, `trust.json`, `models-store.json`, `sessions/`, `v1/ledger.json`, `v1/shims.json`, `reviews/*.request.json`, `reviews/*.result.json`, `.env`, keys, SQLite DBs) and zero leaked secrets in added lines.
- Valid Conventional Commits 1.0 headers.

---

## 2. Branching & Identity Hygiene

- **GitHub Flow**: Keep `main` always clean and green. Work on short-lived branches (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `refactor/<topic>`, `test/<topic>`, `chore/<topic>`) or isolated `git worktree` checkouts; merge via Pull Request (prefer **Squash and Merge** or clean **Rebase / Fast-Forward**) after CI `Verify` passes; never force-push to `main`.
- **Public Email Hygiene**: Prefer your GitHub `noreply` email (`<id>+<username>@users.noreply.github.com`) via `~/.gitconfig` `includeIf`:
  ```ini
  [user]
    name = your-github-handle
    email = 12345678+your-github-handle@users.noreply.github.com

  [sheba]
    allowedEmailPattern = @users\\.noreply\\.github\\.com$
  ```
- **No Temp Files or Live Agent State**: Keep ad-hoc probes outside Git (or in gitignored `tmp/` / `scratch/`). Use distinct synthetic names (e.g., `sample_host.toml`, `fake_auth.json`) for test fixtures and placeholders (`<TOKEN>`) in `.env.example`.

---

## 3. Commit Message Convention

Follow **[Conventional Commits 1.0](https://www.conventionalcommits.org/)**:

```text
<type>(<optional-scope>): <short imperative summary>
```

- **Types**: `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci`, `chore`, `revert`.
- **Suggested scopes**: `cli`, `safeio`, `config`, `policy`, `state`, `jsonedit`, `shims`, `pi`, `codex`, `dsh`, `agy`, `resources`, `skills`, `mux`, `review`, `nvim`, `spec`, `docs`, `repo`.
- Keep headers concise (recommended `<= 72` chars, **hard limit `<= 100` chars**) and keep commits atomic.

---

## 4. Development, Testing & Documentation Standards

- **Scope & Design Alignment**: Changes should align with [docs/DESIGN.md](docs/DESIGN.md) and [ROADMAP.md](ROADMAP.md). Avoid silent scope creep (no patching host binaries, no standalone fullscreen TUI, no bypassing secret/endpoint boundaries).
- **Python 3.12+**. From the repository root, run `uv sync --frozen --dev` to prepare the environment. Run `uv run --frozen --offline ruff format --check .`, `uv run --frozen --offline ruff check .`, and `uv run --frozen --offline pytest` as in [CI](.github/workflows/ci.yml). Keep `src/sheba/` stdlib-first.
- **Pull requests**. Use the [PR template](.github/PULL_REQUEST_TEMPLATE.md) to separate local results from [isolated host tests and live session evidence](docs/DESIGN.md#status-vocabularies--evidence-ladder-l0l3). List missing prerequisites and checks you skipped.
- **Honest Verification Evidence**: Keep test execution statuses (`PASS` / `FAIL` / `BLOCKED` / `NOT RUN`) separate from capability states (`passed` / `failed` / `unmet` / `unverified`), and never let disk state vouch for runtime selection or terminal tests vouch for orchestrator threads.
- **Language policy.** English is authoritative. For user-facing changes, update [README.md](README.md) first, then update the [Simplified Chinese README](README.zh-CN.md) in the same pull request. Keep prerequisites, commands, examples, versions, status, and limitations consistent across both. Internal documents may remain in English only.
- **Security Disclosures**: Follow [SECURITY.md](SECURITY.md) — never post real `host.toml`, `auth.json`, tokens, or private URLs in issues or PRs.

---

## 5. Licensing

All contributions to Sheba are licensed under the **[MIT License](LICENSE)**. This license does not cover the [Pokémon character in the icon and banner](README.md#license).
