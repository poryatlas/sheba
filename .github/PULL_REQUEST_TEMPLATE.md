## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Scope

- [ ] Aligned with `docs/DESIGN.md` and `ROADMAP.md`
- Milestone / Capability: <!-- e.g. v0.1 3-Layer Config Core, Pi & Codex Management & T3 Code Shims / #12 -->

## Verification Evidence

<!-- List exact commands run and clearly distinguish L0/L1 offline checks, L2 isolated real-host tests, and L3 real terminal/orchestrator evidence. -->

- [ ] Repository hygiene & CI checks pass (hooks, whitespace, forbidden paths, secret scan, Markdown links/anchors)
- [ ] Product L0 / L1 offline suites status: <!-- PASS / FAIL / BLOCKED / NOT RUN (e.g. ruff, pytest, zero-secret-open tracer) -->
- [ ] L2 / L3 evidence explicitly tagged (`passed` / `failed` / `unmet` / `unverified`) with no cross-entry vouching
- [ ] Reviewed `git diff` to confirm no temporary scripts, local paths, `host.toml`, `auth.json`, `trust.json`, or secrets are included

## Documentation & Compatibility

- [ ] For user-facing changes, updated the English `README.md` first and synced `README.zh-CN.md` in this PR
- [ ] Updated `ROADMAP.md` and `docs/DESIGN.md` where applicable
- [ ] No unintended breaking changes to CLI flags, exit codes, JSON contracts, or schemas
