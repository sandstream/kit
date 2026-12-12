### Fixed

- **`scripts/prepush.mjs` no longer passes files that `.semgrepignore` excludes to Semgrep.** The
  changed-file Semgrep step named each changed file as an explicit target, and Semgrep scans an
  explicit target even when `.semgrepignore` lists it. A branch that touched
  `.github/workflows/security.yml` then failed prepush on an internal matching error in
  `yaml.github-actions.security.gha-curl-pipe-shell` (Semgrep 1.186.0 and 1.187.0 alike), on a file
  CI never scans. The step now drops the paths `.semgrepignore` covers before it runs.
