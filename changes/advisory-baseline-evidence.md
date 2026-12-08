### Fixed

- A damaged advisory baseline fails the check and stays intact. `kit security advisories --accept` checks for changed inputs before writing. The JSON check retains advisory evidence when an audit is incomplete.
