### Added

- **`kit check` says what a guess at a Supabase sign-in code costs.** From the code length, its life and
  the check limit in `supabase/config.toml`, it computes the share of all codes that 1,000 addresses can
  try while one code lives: 36% with the defaults, 0.36% with eight digits. It warns at 1% or more
  (`src/check-supabase-otp.ts`). The hosted project's own settings are not read.
- **`kit gha-audit` warns when a self-hosted runner runs a pull request's code** (medium). An `if:` that
  keeps forks out clears it (`src/gha-self-hosted.ts`). A runner chosen by an expression, a group or
  another label is not seen.
