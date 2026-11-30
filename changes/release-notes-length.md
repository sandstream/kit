### Fixed

- The publish workflow no longer fails at the release step when a version's changelog section is longer than GitHub allows. `scripts/changelog-section.mjs` now cuts the notes at a line break below GitHub's 125 000-character limit, says that they are shortened, and links to the full changelog. v7.7.0's section was 135 558 characters: npm published the version, and the release was refused with HTTP 422. Notes that already fit are unchanged byte for byte.
