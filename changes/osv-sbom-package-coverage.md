### Fixed

- OSV scans of Maven CycloneDX SBOMs now require a package inventory that matches the selected file. Confirmed findings keep their verified source locations when the remaining inventory is incomplete.
- OSV and Grype verify that the reported SBOM path resolves to the selected file before they report coverage.
