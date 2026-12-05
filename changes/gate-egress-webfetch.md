### Security

- **The opt-in `gate-egress` now checks Claude Code's `WebFetch` calls against the signed
  `[scope].egress`.** Its matcher was `Bash|PowerShell`, so an agent reached any host through
  `WebFetch` past the scope (the GHSA-9fqx path). `kit agent-config --broker-gate` now writes
  `Bash|PowerShell|WebFetch` and widens an older entry in place; until then `enforcement gate
  liveness` fails where the gate is wired. The gate compares the host the URL parser reads, so
  userinfo, a fragment or backslash before `@`, ports, case and IDN homographs do not pass as an
  allowed host, and it denies a URL that is not an absolute `http(s)` URL. The gate stays opt-in.
  Not gated, and printed by `--broker-gate`: Claude Code's `WebSearch` and MCP fetch tools, and
  the fetch tools of Codex, Cursor, Cline, Gemini CLI, OpenCode, Kiro, Amazon Q, Factory Droid,
  Augment and Antigravity. Found by kit-research `spikestrip-vs-kit` and
  `artex-divd-incident-and-advisories-vs-kit` (decision sweep 2026-12-04, item 1.4).
