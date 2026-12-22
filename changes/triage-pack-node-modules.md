### Fixed

- `kit triage skill` on a pack now says when it did not read a `node_modules` folder that the pack ships outside its skills. It skipped those without a word, so the coverage looked complete. A `node_modules` inside a skill was read before and still is.
