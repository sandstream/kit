# One memory per work context

Written 1 December 2026. Status: open. This task concerns kit and ctx.

ctx is a local tool. It selects a work context from the current folder. For
each context, it sets the login folders of the tools, for example
`CLAUDE_CONFIG_DIR` and `CODEX_HOME`.

Lessons from customer work come to kit only in anonymous form.

## State on 1 December 2026

- kit keeps all sessions in one shared database, `~/.kit/memory.db`.
  `kit memory search --global` searches all projects.
- kit reads sessions only from `~/.claude/projects`, or from
  `KIT_CLAUDE_DIR`. Refer to `dist/memory/parser.js`, function
  `getClaudeProjectsDir`.
- ctx sets `CLAUDE_CONFIG_DIR` for each context. Thus, the sessions of a
  context with its own account go to `~/.workctx/<context>/claude/projects`,
  and kit does not read them. This separation is an accident. kit does not
  have a design for it.
- All contexts that use `~/.claude` go into the same database. Thus, a
  session about one customer can appear in a search from a session for a
  different customer.
- kit has the variables `KIT_MEMORY_DB`, `KIT_MEMORY_DIR`, `KIT_CLAUDE_DIR`
  and `KIT_CODEX_DIR`. Nobody has tested that all paths use them: hooks, MCP
  and search.

## Requirements

1. **One memory for each context.** Each context has its own database, for
   example `~/.workctx/<context>/kit/memory.db`.
2. **Correct sources.** kit reads sessions from the `CLAUDE_CONFIG_DIR` and
   the `CODEX_HOME` of the context.
3. **Deletion for each customer.** When a customer engagement stops, the
   removal of the context folder must be sufficient. No data from the
   customer can stay in a shared database.
4. **No search across contexts.** `--global` searches only in the current
   context.
5. **Shared team memory.** The shared memory (`.kit/shared/memory.jsonl`)
   stays with the repository. This task does not change it. It is already
   specific to each repository.

## Procedure

- **Short term, in ctx:** ctx sets `KIT_MEMORY_DB`, `KIT_CLAUDE_DIR` and
  `KIT_CODEX_DIR` for each context, as it sets `CLAUDE_CONFIG_DIR`. First,
  make sure that hooks, MCP, indexing and search use these variables.
- **Long term, in kit:** add the requirements above to phases 2 and 3 of
  `docs/plans/2026-11-03-kit-modules-plan.md`. That plan keeps the current
  database. Thus, a split for each context needs a reviewed decision and a
  migration of the current data.
- **Current data:** the shared database already contains sessions from
  different contexts. Decide if they move to their contexts or stay.

## Claude memory files for Codex

kit reads the Claude sessions (`projects/*.jsonl`). kit does not read the
Claude memory files (`projects/<project>/memory/*.md`). This was examined in
the kit code on 1 December 2026. The memory files are the Claude summary of
the current rules and decisions. Codex does not see them.

1. kit reads the Claude memory files for each project. kit indexes them as a
   separate type, not as sessions.
2. kit reads from the `CLAUDE_CONFIG_DIR` of the context, not only from
   `~/.claude`.
3. The Codex start hook shows the memory files of the project, not only the
   search results.
4. When Claude changes or removes a memory file, kit does the same change.

This work fits phase 3 of the kit modules plan, where the import becomes
adapters.

## Reason

A consultant works for many customers. A customer can give the consultant a
Claude account of its own. Or the work goes through the account of the
consulting company. In both cases, the data of each customer must stay
separate, and it must be possible to delete it for each customer. A data
processing agreement applies to one subscription.

## Related tasks

- `docs/plans/2026-12-01-agent-handover.md`: automatic handover between
  agents.
