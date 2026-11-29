### Fixed

- Verify the crates.io package versions from each `Cargo.lock` before accepting a complete OSV report. Reports that omit locked versions or cannot distinguish Git and alternate registry origins leave coverage incomplete.
