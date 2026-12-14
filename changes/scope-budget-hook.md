### Added

- **`kit hooks add scope-budget`: a pre-push hook that runs `kit scope --budget`, and a `kit scope` step in kit's CI templates.** `kit scope` (kit#1365) measured a branch's growth past its first commit, but nothing ran it. The hook fails a push over a `[review]` threshold in `.kit.toml` (`max_growth`, `max_new_files`, `max_test_share`, `flag_faked_calls`, `flag_test_oracle`) and names it; with no threshold set, or on a push of the default branch itself, `--budget` prints one line and passes, so installing it never blocks a project that has not chosen a number. Measured on the shape of kit-research `review-loop-scope-creep-vs-kit` (a 17-line change and one 107-line defensive "fix" round, 7.3× growth): with `max_growth = 2.0` the push is refused, without it the push goes through. The step is in `templates/github`, `templates/gitlab`, `templates/bitbucket` and the `kit ci --init gitlab|bitbucket` snippets. It reads git only, so it holds every person and agent that pushes; pausing a harness's review loop between pushes is not covered.

### Fixed

- **`kit hooks add` keeps the steps of a hook kit already wrote.** Adding a second built-in on the same git hook rewrote the file with only the new step, so `scope-budget` after `context-check` (both pre-push) would have dropped the context check.
