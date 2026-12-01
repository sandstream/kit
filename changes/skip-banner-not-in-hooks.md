### Fixed

- **The skipped-commit banner no longer prints from agent hooks.** kit printed `[kit] N commit(s) bypassed pre-commit hook` on stderr before every command, also the ones an agent harness runs from its hooks (`gate-*`, `guard-observe`, `statusline`, `hooks context`, `hooks gates`, `memory hook`). A PreToolUse gate that refused a command then showed the banner first and the reason after it, and the session hooks repeated it on every prompt. Those entry points now stay quiet. Every other command still prints the banner.
