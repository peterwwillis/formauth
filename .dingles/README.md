# Issue Tracking with dingles

**IMPORTANT**: This project uses **dingles** for ALL issue tracking. Do NOT use markdown TODOs, task lists, or other tracking methods.

## Quick Start

- `dingles ready` - Check for ready work
- `dingles create --commit --description "Details" --priority 0 "Title"` - Create issue and commit to Git
- `dingles claim <id>` - Claim an issue (assign to yourself and start it)
- `dingles assign <id> [user]` / `dingles unassign <id>` - Set or clear the holder without changing status
- `dingles update --comment "progress update" <id>` - Add a progress comment
- `dingles close --reason "Done" <id>` - Close issue when done
- `dingles update --status open <id>` - Change status (also in_progress, closed)

## Storage

- `dingles init` writes `.dingles/config.json`: `storage_mode` is `current` (issues on your
  working branch) or `branch` (issues on a dedicated branch, working branch kept clean),
  plus `auto_commit`, `auto_fetch` and `auto_push` (all false by default), and
  `allow_dangling_refs` (false: a dependency must name a ticket that exists). The file
  documents every option in its `_documentation` block.
- Nothing is committed or pushed automatically unless the config says so: use `--commit`
  to store issue changes in git, or `--sync` to commit and push.
- `dingles init --mode branch` switches to isolated storage on the `issues` branch.

## Issue Types

- `task` - General work item (default)
- `bug` - Bug report
- `epic` - Large feature with subtasks

## Priorities

- `0` (P0) - Critical
- `1` (P1) - High
- `2` (P2) - Medium (default)
- `3` (P3) - Low
- `4` (P4) - Backlog

## Workflow

1. `dingles ready` - Find unblocked issues
2. `dingles claim <id>` - Claim your task (a ticket another assignee holds is
   refused; take it over deliberately with `--force`. Use `--if-unassigned` to
   only ever grab free work, and `--expect-version N` to refuse a stale read)
3. Work on it, adding progress comments: `dingles update --comment "Found root cause" <id>`
4. `dingles close --commit --reason "Done" <id>` - Complete

## Useful Commands

- `dingles list` - List all issues
- `dingles show <id>` - Show details (includes comments)
- `dingles update --comment "text" <id>` - Add a comment
- `dingles update --comment-file path <id>` - Add comment from file ('-' reads stdin)
- `dingles create --from-file path "Title"` / `dingles update --from-file path <id>` - Long description from a file
- `dingles claim --from-file path <id>` - Claim comment from a file; `dingles close --from-file path <id>` sets the description (close is `update --status closed`)
- `dingles update --author ai --comment "text" <id>` - Add comment as AI agent
- `dingles stats` - Statistics
- `dingles update --status open <id>` - Set any status (open, in_progress, closed)
- `dingles tree` - Dependency tree
- `dingles dep add <child> <parent>` - Add dependency

## Rules

- Use dingles for ALL task tracking
- Create issues when discovering new work.
- Change issue state with `claim` (in_progress), `close` (closed), or `dingles update --status <status>` for any other transition. Set the holder with `dingles assign <id> [user]` or `dingles unassign <id>`, and priority with `dingles update --priority`.
- Use `dingles ready` before asking "what should I work on?"
- Use `--depends-on` to link discovered work and prevent duplicating effort.
- Add progress comments as work proceeds with `dingles update --comment`.
- Closed issues still accept comments: use `dingles update --comment "lesson" <id>` to record post-close context without reopening.
- Reopen a closed issue when work must resume: `dingles update --status open <id>`.
- Always close issues when finished.
- Do NOT create markdown TODO lists
- **Never read or handle dingles storage files directly (neither `.dingles/events.jsonl` nor
  `.dingles/issues/`). Only use the dingles cli tool.**
- **Never check out or switch to any dingles-related branch (e.g. an "issues" branch).**
  Issues are managed only through the `dingles` CLI from your normal working branch.

## Where the record lives (for diagnosis only)

- `.dingles/issues/` is a **cache** of the storage branch, not the store. It is gitignored,
  so `git clean -xdf` deletes it. Never treat it as a backup, and never remove a ticket by
  deleting its file — use `dingles delete`.
- In branch mode a command log sits in the git directory, outside the cache, at
  `$(git rev-parse --git-dir)/dingles-audit.jsonl`: one JSON line per store write (time,
  argv, directory, pid, build, event, detail). It answers "which command did this" and is
  the first place to look after anything unexplained. It is local-only and never pushed.
- A commit that removes issues keeps the tip it replaced as
  `refs/dingles/backup/<branch>-<timestamp>`, and every commit message carries
  `issue files: added N, removed M`. `git for-each-ref refs/dingles/backup` lists what is
  recoverable; `dingles merge <ref>` restores it.
