### Added

- `kit agent-audit` and `kit check` name the model endpoint Gemini CLI is pointed at: `GOOGLE_GEMINI_BASE_URL`, `GOOGLE_VERTEX_BASE_URL` and `CODE_ASSIST_ENDPOINT` from the environment, the project `.gemini/.env` and `~/.gemini/.env`, host only, as for Claude Code's `ANTHROPIC_BASE_URL` (loopback warns, plain HTTP off loopback fails, another HTTPS host warns). Gemini CLI leaves the endpoint row's "not read yet" list. A plain `.env` is not read.
