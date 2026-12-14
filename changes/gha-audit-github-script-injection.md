### Fixed

- `kit gha-audit` now flags event text an outsider writes (an issue, pull request or comment title or body, a branch name, a commit message) expanded by `${{ }}` in the `script:` input of `actions/github-script` (high, CWE-94). GitHub pastes the text into the JavaScript before it runs, with the job's token, the same injection as in `run:`; before, such a workflow passed with "no untrusted text in a shell or agent".
