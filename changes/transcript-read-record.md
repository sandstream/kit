### Added

- `kit gate-bash` writes an audit event, `transcript-read`, when an agent's shell command names another session's transcript (Claude Code's `projects/`, Codex's `sessions/` or `archived_sessions/`, Gemini CLI's `chats/`). It records which harness's transcripts and which session asked, never the path or the command, and it stops nothing. The session's own transcript and Claude Code's project memory are left out. Gemini CLI's and Cline's read tools are recorded too; Claude Code's `Read` tool is not, because kit does not hook it.
