### Added

- **`kit triage repo <target> --then-scan` scans the code after the metadata triage passes.** The
  metadata triage still runs first and fetches nothing; only when it passes does kit shallow-clone
  the repo into a fresh temp dir with hooks off (`-c core.hooksPath=/dev/null`, a clone without a checkout,
  then checkout, `GIT_TERMINAL_PROMPT=0`), rename the repo's own `.kit.toml`, baseline and scanner
  ignore files with an `.untrusted` suffix so it cannot silence its own scan, run
  `kit scan --strict` with the caller's config, delete the clone, and write a receipt to
  `.kit/triage-scans/` with the commit and each command run. It never runs the repo's code. This
  reverses "triage never fetches" only under the flag; `triage.py` and the docs say so. Found in
  kit-research `reporecon-vs-kit`.
