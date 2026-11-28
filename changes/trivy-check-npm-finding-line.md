### Fixed

- Require an unchanged npm lockfile and a matching package declaration before `kit check` reports a Trivy finding line. Keep the finding and its safe labels when the line cannot be confirmed.
