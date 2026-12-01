# Automatic handover between agents

Written 1 December 2026. Status: open. This task concerns kit.

## Background

The user changes between Claude and Codex in the same project. The next
agent must find all necessary information in locations that both agents
read: `AGENTS.md` as a link to `CLAUDE.md`, decisions in
`kit memory share`, tasks in PAL, and plans in `docs/plans/`. Codex does not
read the Claude memory (refer to `2026-12-01-memory-per-context.md`).

## Solution

A change between Claude and Codex, or to a new session, must not depend on a
person who remembers to do a handover.

- **Trigger 1:** the Claude Code hook `PreCompact`. It runs before the
  context is compacted.
- **Trigger 2:** a warning that the usage limit of the account is near.
  First, find out if Claude Code or Codex gives such a signal to a hook or
  to the status line.
- **Command:** a new subcommand, with the proposed name `handover`:
  1. The agent writes a summary of 2 to 4 lines.
  2. kit keeps the summary in PAL, with a link to the project and the task.
  3. kit writes a short handover file in the repository: the current work
     and the next step.
  4. kit does not make a commit. kit gives a warning about changes that are
     not committed.
- **Receiver:** the next agent reads the handover through the kit start hook,
  in Claude and in Codex.

## Related tasks

- `docs/plans/2026-12-01-memory-per-context.md`: one memory for each work
  context.
