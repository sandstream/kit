### Fixed

- The Maven Grype delegate verifies the planned SBOM and checks that SARIF includes the findings from the same run's native JSON report. A strict scan rejects missing or unrelated source evidence.
