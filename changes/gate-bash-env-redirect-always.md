### Security

- **`gate-bash` refuses a shell redirect or `tee` into `.env*` whether or not `gate-egress` is
  wired.** `printenv >> .env`, `env > .env`, `printenv | tee .env` and the rest were refused only
  while no `gate-egress` hook was found in the Claude Code settings; with one wired they passed
  with exit 0, although `gate-egress` reads network targets, not file writes, and `gate-env` reads
  only the Write and Edit tools. The rule no longer reads the settings at all, so it holds for
  every harness `gate-bash` is wired in. Templates stay exempt (gate-env's `isEnvFile`:
  `.env.example`, `.env.sample`, …). Measured with Claude Code's and Codex's payloads through the
  compiled CLI (`src/install-gate-exfil.test.ts`). Not verified on macOS: no CI job runs it.
