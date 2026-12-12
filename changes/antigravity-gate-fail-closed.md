### Fixed

- **The Antigravity install gate fails closed when kit cannot run.** Antigravity lets a tool call through when a hook fails, and its `hooks.json` has no field that turns a failure into a deny. With the kit binary missing, agy ran a gated command. The line kit writes in `.agents/hooks.json` now ends with a POSIX `||` fallback that prints Antigravity's deny, and `kit agent-config` upgrades the old line. Windows keeps the old line, because the fallback needs `sh`.
