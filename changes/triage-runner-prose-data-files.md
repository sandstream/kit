### Fixed

- **`kit triage skill` reads a package runner named in a plain `.txt` or `.tsv` file as prose.** English such as "as npx lays them out" in a data file was 38 unpinned-runner warnings on one skill pack (kit-research `100x-engineer-skill-vs-kit`). The runner rule now skips a `.txt`/`.tsv` file that has no shebang and is not under a `scripts`, `script`, `bin`, `hooks`, `.githooks` or `.husky` folder, and the report says so for each such file. The other script rules (pipe-to-shell, uploads, tampering) still read every line, and every other extension is read as before.
