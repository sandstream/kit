### Fixed

- The publish job no longer fails after npm has published. The SBOM action's own upload to the GitHub release got "Not Found" when it downloaded its workflow artifact (7.10.0 and 7.11.0), so the SPDX SBOM never reached the release. The job's attach step now uploads both SBOMs and reads them back, and the job no longer gets `actions: read`.
