### Added

- SARIF imports retain validated file URIs, line numbers and rule IDs with findings. Kit keeps findings visible when source coordinates are missing or invalid. The scan merger preserves locations from multiple scanners, and SARIF export writes them back as physical locations.
- SARIF export preserves each source pattern. Import reports invalid artifact references while retaining valid positions.
- SARIF keeps reported file and pattern labels when a source line is unavailable.
- Separate SARIF findings with the same rule keep their scanner identities through scan export.
- Offline Semgrep sign-in placeholders no longer make findings in different files share an identity.
- SARIF import keeps valid locations and report labels when part of a structured source is invalid.
