### Security

- `gate-bash` refuses `agy --dangerously-skip-permissions`: an agent that starts Antigravity with its approvals off. The same flag was refused for Claude Code, OpenCode and Grok, but not for Antigravity. `agy` without the flag, and `agy --mode auto`, still run.
