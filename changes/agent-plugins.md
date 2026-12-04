### Added

- **`kit agent-plugins`: which Claude Code plugins a project should turn off, and which are worth
  a look.** It reads what a reader can check in the repository (`Package.swift`, `*.xcodeproj`,
  `vercel.json`, `supabase/config.toml`, `@sentry/*`, `stripe`, `*.swift` files and so on, for 32
  plugins) and compares it with the plugins on in the project and the installed catalogs. A plugin
  is suggested off only when kit has signals for it and none is present; one kit has no signals for
  is named as not judged. Each plugin worth a look names its triage command first. `--apply` turns
  the suggested-off plugins off in `.claude/settings.local.json` and keeps every other setting; kit
  never turns a plugin on. `kit check` has a row `agent plugins for this project`: a low warning
  when plugins are on that nothing in the project uses, never a failure. In one Swift and Rust app
  it suggested turning off nine (vercel, stripe, sentry, supabase, ...) and a look at `swift-lsp`
  and `rust-analyzer-lsp`.
