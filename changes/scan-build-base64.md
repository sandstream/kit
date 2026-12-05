### Fixed

- **`kit security scan-build` decodes a base64 literal passed to a decoder.** A key stored as
  `atob("<base64>")` in `dist/main.js` passed with exit 0 (kit-research gate battery, row
  `S06-base64`, re-run 2026-12-04). A string literal that is the argument of `atob(…)`,
  `b64decode(…)`, `urlsafe_b64decode(…)` or `Buffer.from(…, "base64" | "base64url")` is now decoded,
  up to 64 KiB, and the build patterns run on the decoded text; a finding reports the literal's
  line. Other base64 runs are not decoded, so embedded fonts, images and wasm are not read as text.
  In three cloned repos (55,677 files) no decoder call had a base64 literal argument, so the change
  added no finding there.
