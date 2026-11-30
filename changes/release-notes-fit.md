### Fixed

- Shortened release notes keep the `### Security` section whole and never stop in the middle of an entry. `scripts/changelog-section.mjs` cut an oversized section from its end, and the changelog puts Security last, so v7.7.0's notes kept 1 of its 20 Security entries and ended mid-sentence. It now drops whole trailing entries from the largest other section first (Fixed, then Added, …), says in that section how many entries it left out, and keeps all 20 Security entries in v7.7.0's notes at 119 872 characters. Notes that already fit are unchanged byte for byte.
