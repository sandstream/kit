### Fixed

- The OSV image delegate exports the resolved Docker image by ID and checks the reported layer digests. A strict scan rejects absent or mismatched image evidence and retains reported findings.
