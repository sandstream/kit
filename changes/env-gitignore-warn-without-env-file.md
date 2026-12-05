### Changed

- **`.env gitignored` warns instead of failing when the repository has no dotenv secret file.** A
  missing ignore rule for `.env`, `.env.local`, `.env.*.local` or `.env.keys` stays a high
  failure when a real dotenv file (`.env`, `.env.*`, `.envrc`, tracked, untracked or ignored)
  exists, and becomes a medium warning when none does; templates such as `.env.example` do not
  count. The detail says which case applies. The 2026-12-04 sweep of 197 public repos failed this
  row in 184 of them; 156 of those 184 have no dotenv secret file and now warn.
