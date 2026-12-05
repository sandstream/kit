### Added

- **`kit scope [--base <ref>] [--start <commit>] [--json]` reports how far a branch has grown past
  its first commit, from git alone.** Three numbers against the merge-base with the default
  branch: growth (lines changed now ÷ lines changed at the start commit), the files touched outside
  the start commit's file set (listed as new production files, existing production files and
  tests), and the test : prod lines added. `--start` declares the start commit when a rebase or a
  scaffold commit moved it. Opt-in `[review]` thresholds in `.kit.toml` (`max_growth`,
  `max_new_files`, `max_test_share`) make it exit 1 and name the one exceeded, so a person looks;
  unset, it only reports. No model, no judgement of the change, and it reads git, so it applies to
  every harness. From kit-research `review-loop-scope-creep-vs-kit`, where a reviewer loop grew a
  480-line change to 5,228 lines over 19 rounds.
