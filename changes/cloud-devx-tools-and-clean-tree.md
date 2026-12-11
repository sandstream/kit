### Fixed

- `installTools` (`kit fix`) now catches per-tool exceptions so a failure in one tool no longer prevents remaining missing tools from being installed.
- `kit fix` writes local mise tool pins to gitignored `mise.local.toml` when no `mise.toml` or `.mise.toml` exists, and `patchGitignore` ignores both `.kit-triage.jsonl` and `mise.local.toml` to keep cloud working trees clean.
- `kit fix` refreshes `.kit/cli-lock.json` after installing tools or when a recorded source (such as `manual`) contradicts the currently measured installer (such as `mise`).
- Documented cloud/container agent session setup (including `mise` installation and `KIT_ALLOW_DOWNLOAD=1` for `bumblebee`).
