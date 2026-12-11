### Added

- `gate-bash` (`src/nested-agent-bypass.ts`) now refuses nested `claude` launches that disable hooks (`--settings '{"disableAllHooks":true}'` or `--setting-sources` omitting `project`/`local`) and nested `codex` launches combining `-c`/`--config` `approval_policy=never` with `sandbox_mode=danger-full-access` (or `-a`/`-s` equivalents).
