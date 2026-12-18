### Fixed

- `kit agent-audit` no longer labels an allow rule that sends data off the machine as narrow. `Bash(git push *)` (which also matches `git push --force`), `npm`/`pnpm`/`bun`/`yarn` publish, `cargo publish`, `twine upload` and `docker`/`podman push` now count as a way out, and a wildcard `gh` grant (`Bash(gh api *)`, `Bash(gh:*)`) as untrusted input and a way out, in the rule ledger and the lethal-trifecta check. Read-only and local commands (`git status`, `git commit *`, an exact `gh pr view 12`) stay narrow.
