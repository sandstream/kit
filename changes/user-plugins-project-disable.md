### Fixed

- **`kit check` and `kit agent-audit` no longer report a Claude Code plugin the project turns
  off.** They read `enabledPlugins` from `~/.claude/settings.json` only, so a plugin turned off in
  the project's `.claude/settings.json` or `.claude/settings.local.json` was still audited and
  called "loaded into every agent session on this machine". It does not load there. The flags now
  apply as Claude Code reads them: user, then project, then local, the later one winning. In
  kit's own repository, whose local settings turn off posthog, sentry, vercel and others, `kit
  check` went from 324 failures and 256 warnings to 23 and 82; the 620 rows from those plugins are
  gone.
