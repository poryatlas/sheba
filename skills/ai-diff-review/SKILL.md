---
name: ai-diff-review
description: Prepare versioned diff annotations and interpret structured feedback for the Sheba ReviewBridge workflow.
---

# AI diff review

In Sheba v0.2, use this workflow to draft annotations for manual review. Live host-local Neovim `ReviewBridge v1` execution through `sheba review` is deferred to v0.3.

## Prepare `ReviewRequest v1`

1. Verify the authorized worktree and inspect the requested Git range or paths. Record the base and head revisions so the reviewer can reproduce the same diff. Review relevant context with credential stores and session transcripts closed.
2. Anchor each actionable finding to a worktree-relative path and the affected diff side (`old` or `new`). Use one-based `start_line` and `end_line` on that side. Give each annotation a unique `id`, a `severity`, a concise `title`, an evidence-based `body`, and a `suggestion` when the correction is clear. Use `null` when no suggestion is ready.
3. The request carries `schema_version: 1`, a `session_id`, absolute `repo_root` and `worktree_path`, and `diff` with `mode`, `base_ref`, `head_ref`, and `paths`. Include `focus` (`path`, `line`, `col`) when opening at a particular location, along with `annotations` and a bridge-assigned `result_path`. Keep private endpoints, credentials, and unrelated file contents out of the payload.

The v0.3 bridge writes the request atomically under its owner-only (`0700`) review directory. Its host-local Neovim invocation uses a fixed bootstrap and passes request data through `vim.env` or literal argv tokens.

## Handle `ReviewResult v1`

- Expect `schema_version: 1`, the matching `session_id`, `status`, `reason`, `summary`, and `comments`. Each comment carries `path`, `start_line`, `end_line`, `side`, `body`, and `action` such as `request_change`.
- A `submitted` result carries the reviewer's feedback. A clean host-editor exit with no result produces `cancelled` with `reason` set to `closed_without_result`, a `null` summary, and empty comments. A remote client disconnect leaves the host-editor outcome pending.
- The bridge accepts results only from a safe-open, single-link regular file under the authorized review directory. Corrupt payloads, a mismatched session, and comment paths outside the worktree fail closed with exit `6`.
- Revalidate submitted anchors against the reviewed revision before acting. When the diff changes, re-anchor affected findings and rerun the relevant checks.
