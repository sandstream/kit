### Fixed

- **Agent hooks no longer carry kit's own notices.** kit printed the skipped-commit banner (`[kit] N commit(s) bypassed pre-commit hook`) before every command and the update notice after it, also in the commands an agent harness runs from its hooks (`gate-*`, `guard-observe`, `statusline`, `hooks context`, `hooks gates`, `memory hook`). A PreToolUse gate that refused a command showed the banner first and the reason after it, and a session start showed the update notice once per kit hook. Those entry points now print neither. Every other command still prints both.
