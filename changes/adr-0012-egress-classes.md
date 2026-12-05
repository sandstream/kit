### Fixed

- **ADR-0012's list of what kit enforces today matches `main` again.** It still said
  `curl -d @.env https://…` passes without the `gate-egress` opt-in; `gate-bash` has refused an env
  file as request data or an upload, and the cloud metadata service, for every harness since #1322.
  The class 1 lines now also name Claude Code's `WebFetch` (#1307) and Codex (#1335) for
  `gate-egress`, and class 5 names the access changes #1321 refuses (`gh repo edit --visibility`,
  branch protection), which the "does not enforce" list still showed as passing. What still passes
  stays listed, measured again on 2026-12-05. `enforced_by:` names the tests that hold the new
  lines. The ADR stays proposed.
