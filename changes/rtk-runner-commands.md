### Security

- The command gate now sees the command behind RTK's `run`, `bypass`, `proxy`, `err`, `test` and `summary`. An install or a `curl … | sh` behind one of them passed before, and so did anything inside `rtk run -c "…"`. A command string without a named shell is refused, because kit cannot read it. `rtk --skip-env` in front of a harmless command is no longer refused.
