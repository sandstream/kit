### Added

- **`kit check` warns when a harness does not read instruction text because it is past a documented
  limit.** The new row `instruction text past harness read limits` sums the `AGENTS.md` chain from
  the project root to every directory that has one, and names each file Codex reads only in part or
  not at all: Codex stops adding files at `project_doc_max_bytes`, 32,768 bytes by default, so the
  nested file nearest the work is the one lost. A `project_doc_max_bytes` in the repo's
  `.codex/config.toml` replaces the default. The same table holds Claude Code's 40,000-character
  limit for a subdirectory `CLAUDE.md` or an on-demand rules file and its 4 MiB limit for any
  `CLAUDE.md`, each with its source. The row warns and never fails, and it names the harnesses
  whose limits are not in the table. From kit-research `harness-reading-list-vs-kit`.
