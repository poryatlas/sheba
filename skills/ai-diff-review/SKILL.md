---
name: ai-diff-review
description: Prepare Git diff annotations, open them in host-local Neovim with sheba review, and interpret structured feedback.
---

# AI diff review

In Sheba v0.3, `sheba review` opens a Git diff and its annotations in Neovim on
the worktree host. Verify the worktree, inspect the selected diff, and record the
base and head revisions for a range review. Keep credential stores and session
transcripts closed and keep secrets out of paths and prose.

## Launch a review

```sh
sheba review main...HEAD --path src/app.py --annotations findings.json --wait --json
```

- Use `--cwd <dir>` or `-C <dir>` to select the Git worktree. With no diff
  selector, the default is `working_tree`.
- Use `--base <ref> --head <ref>` or positional `A..B` to compare two refs.
  Positional `A...B` compares the merge base of `A` and `B` to `B`. Use repeatable
  `--path <relpath>` to select worktree-relative paths or restrict a range. A
  single path can also be passed positionally.
- Use `--focus <path[:line[:col]]>` to set the opening position. Omitted line
  and column values default to `1`.
- Use `--annotations <file|->` to read a JSON array of `0..1000` annotations
  from a file or stdin (`-`). Relative filenames resolve against the verified
  worktree root.
- Set `--target <direct|pane|window>` to override the plugin's `target_mode`,
  which defaults to `direct`. For pane or window targets, `--backend <rex|tmux|zellij>`
  selects the mux backend. `zellij` is reserved in v0.3.
- Direct review always waits. Pane and window launches return session metadata
  by default. Use `--wait` to wait for the host editor and `--json` for
  machine-readable output.

## Configure the host plugin

The worktree host's owner configures `[review_plugin]` in owner-only `0600`
`host.toml`. Prefer the fixed, injection-free `lua_module` or `ex_command` hook
for standard Neovim integrations. Set `mode = "lua_module"` and a `module`
exposing `open(request_path)`, or set `mode = "ex_command"` and a registered
`command`. Sheba runs `nvim -c 'lua ...' --` with a fixed bootstrap that reads
`vim.env.SHEBA_REVIEW_REQUEST` and dispatches through `vim.env.SHEBA_REVIEW_MODULE`
or `vim.env.SHEBA_REVIEW_CMD`.

For a trusted custom executable, set `mode = "argv_template"` and include
`{request_path}` as a standalone argument. The wrapper MUST treat `{request_path}`
strictly as an inert filesystem data path, keeping it out of shell, script, and
editor code evaluation. It can pass the path to Neovim via `SHEBA_REVIEW_REQUEST`.

## Prepare `ReviewRequest v1`

Sheba writes the request atomically as a `0600` file in the owner-only `0700`
`$XDG_RUNTIME_DIR/sheba/reviews/` directory. When `XDG_RUNTIME_DIR` is unset or
empty, Sheba uses `$XDG_STATE_HOME/sheba/run/reviews/`.

The request is a closed JSON object with exactly `schema_version` (integer `1`),
`session_id`, `repo_root`, `worktree_path`, `diff`, `focus`, `annotations`, and
`result_path`. The root, worktree, and bridge-assigned result paths are absolute.

- `diff` contains `mode` (`working_tree`, `range`, or `paths`), `base_ref`,
  `head_ref`, and `paths`. Ref fields are `null` outside `range` mode.
- `focus` is `null` or an object with `path`, `line`, and `col`.
- Each annotation has a unique `id`, a worktree-relative `path`, one-based
  `start_line` and `end_line`, and `side` (`old` or `new`). Provide a `severity`
  (`info`, `warning`, or `error`), concise `title`, evidence-based `body`, and a
  `suggestion` or `null`.

## Handle `ReviewResult v1`

The plugin writes the result to a temporary `0600` regular single-link file in
the review directory, then atomically replaces `result_path` with it.

The result is a closed JSON object with exactly `schema_version` (integer `1`),
the matching `session_id`, `status` (`submitted` or `cancelled`), `reason`,
`summary`, and `comments`. `reason` and `summary` are strings or `null`, with
`reason` set to `null` for `submitted`. Each comment has `path`, `start_line`,
`end_line`, `side`, `body`, and `action` (`comment`, `request_change`, `approve`,
or `question`). Anchor comments to worktree-relative paths and one-based lines
on the `old` or `new` side.

For synchronous reviews, Sheba safe-opens and validates the result in the
verified review directory after the editor exits cleanly. A clean host-editor
`exit 0` with no result file yields `exit 0` with a deterministic `cancelled`
result, `reason` set to `closed_without_result`, `summary` set to `null`, and
`comments` set to `[]`.
A remote client disconnect leaves the wait pending for the host-editor outcome.

Revalidate submitted anchors against the reviewed revision before acting. When
the diff changes, re-anchor affected findings and rerun the relevant checks.

## Exit codes

- `exit 3` indicates a missing `[review_plugin]` binding.
- `exit 4` indicates authorization denial for a copied grant identity, a copied
  or unverifiable linked worktree, or unsafe Git config includes or alternates.
- `exit 5` indicates an unavailable editor or mux backend, an editor launch
  failure, or Git lacking `--no-lazy-fetch` for a partial clone.
- `exit 6` indicates a non-zero or signaled editor exit, mux server disconnect,
  external close, an indeterminate outcome, or an invalid, mismatched, or unsafe
  `ReviewResult v1`. This includes wrong mode (`!= 0600`), wrong owner, FIFOs,
  symlinks, hardlinks, invalid JSON or a mismatched session, secret-bearing
  payloads, and escaping or protected comment paths. Sheba leaves the unverified
  `result_path` untouched.
