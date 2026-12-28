# Security Policy

[README](README.md) · [Contributing](CONTRIBUTING.md)

## Reporting Scope

Report issues affecting the current `main` branch. For an older build, include its version or commit and, if known, whether the issue still occurs on `main`.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities, credential leaks, endpoint-binding bypasses, or unsafe file/symlink write issues through public GitHub issues or pull requests.

Sign in to GitHub and open the repository's [Security tab](https://github.com/poryatlas/sheba/security). If **Report a vulnerability** is available, use it to submit a private report. Otherwise, ask a maintainer only how to contact them privately. Share no details until the maintainer confirms a private channel.

Include the following in the private report.

- Affected component, commit hash, or version (CLI, host adapter, exported shim launcher, mux/review bridge, or `sheba.nvim`);
- Clear reproduction steps and threat boundary (e.g., untrusted repository `sheba.toml` privilege escalation, visibility/grant bypass, endpoint-secret lock bypass, symlink/hardlink escape, shell/argv injection in shims or `MuxAdapter`/`ReviewBridge`, secret exposure in `--json` or logs, or unauthorized native write);
- Expected vs. observed behavior.

## Sensitive Data Reminder

When filing normal bug reports, diagnostic dumps, or pull requests, **always redact and exclude**:

- Host-private binding files (`host.toml`) and private internal gateway URLs;
- Agent runtime authentication and state files (`auth.json`, `trust.json`, `models-store.json`, `sessions/`, `v1/ledger.json`, `v1/shims.json`, `reviews/*.request.json`, `reviews/*.result.json`, OS keychain exports);
- API keys, OAuth tokens, bearer tokens, basic-auth URLs, private keys (`.key`, `.pem`, `.age`), and `.env` files;
- Machine-local absolute paths, usernames, or internal corporate hostnames.

## If a Secret Is Accidentally Exposed

Treat any credential committed to Git or pasted into a public issue/PR as compromised immediately:

1. **Revoke and rotate first**: Immediately revoke the exposed API key, token, or OAuth session at the upstream model provider or gateway, and issue a replacement credential.
2. **Audit local permissions**: Confirm machine-private config files (`host.toml`) are owned by your user with mode `0600` and private config/state directories have mode `0700`.
3. **Purge Git history if pushed**: Remove the secret from history (e.g., via `git filter-repo` or BFG) and force-push affected non-protected branches, or contact GitHub Support to clear cached views/PR diffs after revocation.
4. **Verify guardrails**: Ensure `git config --local core.hooksPath .githooks` is enabled locally before making further commits.
