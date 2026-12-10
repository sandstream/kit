### Added

- `kit check` warns about CLIs on the machine that are behind their installer's newest version (`tool currency: <tool>`, low severity), for example `gh`, `op`, `infisical` and `supabase`. `kit tools list --latest` writes `~/.kit/tool-currency.json`; `kit check` reads it, measures again only the tools listed as behind, and starts the lookup in the background when the file is missing or older than 24 hours (`KIT_TOOL_LATEST_TTL_H`). Air-gap posture and CI start nothing. `KIT_TOOL_CURRENCY=off` turns the rows off.
