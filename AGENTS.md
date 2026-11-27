# Agent Instructions

<!-- BEGIN DINGLES INTEGRATION -->

## Issue Tracking

This project uses **dingles** for issue tracking. Read [.dingles/README.md](.dingles/README.md) for full instructions.

**IMPORTANT**: Do NOT use markdown TODOs, task lists, or external issue trackers.

**NEVER read, grep, or parse the `.dingles/` store directly** — enumerate and
search only via the CLI (`dingles list` / `ready` / `show`). The store's file
layout is an implementation detail; hand-handling it corrupts state.

**State changes:** `claim` moves an issue to in_progress, `close` closes it,
and every other transition — including reopening — is
`dingles update --status <open|in_progress|closed>`. Set the holder with
`dingles assign <id> [user]` (or `dingles unassign <id>`), set priority with
`dingles update --priority`.
A ticket another assignee holds is refused, not silently taken over: use
`--force` to take it over deliberately.

**The issue working copy is a cache.** `.dingles/issues/` and
`.dingles/state.json` mirror the storage branch; never commit them. If they
appear in `git status`, the ignore entries are missing — `dingles doctor --fix`
repairs it, and `dingles status` reports it.

<!-- END DINGLES INTEGRATION -->

