### Fixed

- **The gitleaks rules' ReDoS check measures CPU time, so a loaded machine no longer changes its
  verdict.** It timed hostile inputs on the clock, which also counts time the scheduler gives
  other processes: on a loaded CI runner that hid a quadratic regex's 16x growth behind a ratio
  under 10, and under local load it flagged linear shipped rules. One run now settles only a
  regex under both limits, and any other is judged on the fastest of five samples per input.
  Windows keeps the clock, whose process times tick too coarsely. It runs when
  `scripts/gitleaks-rules.mjs` regenerates the data file and in its tests, never at scan time.
