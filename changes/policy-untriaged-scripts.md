### Added

- **`[policy].untriaged_scripts = "deny"` makes the install gate refuse what it only named.** Since
  kit#906, `gate-bash` names on stderr a bare `npm install` / `npm ci` / `pnpm install` that runs
  lifecycle scripts (the project's own `preinstall`, `install`, `postinstall` or `prepare`, and the
  install scripts of locked packages) and a remote script it does not triage, and lets the command
  run. With the new key set to `"deny"` in `.kit.toml`, it refuses them with exit 2 (Cline and the
  stdout-JSON harnesses get their deny), and the message names what the command runs and the safe
  alternative: triage first, or run the install with `--ignore-scripts`, which stays allowed. It
  also refuses, fail-closed, a command of that class it cannot read: a download piped into a command
  named by a variable or a substitution (`curl … | $SHELL`, which passed silently before) and a
  command over 100,000 characters that mentions a download or an install. The default,
  `"notice"`, changes nothing. A value other than `"notice"` or `"deny"` fails to load, and while
  the key is set in a `.kit.toml` that does not load the gate treats it as `"deny"`. Owner decision
  recorded in kit-research `binance-2026-10-29-incident-vs-kit`.
