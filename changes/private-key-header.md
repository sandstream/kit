### Fixed

- `kit triage skill` reports a private key only for a whole PEM block (`BEGIN … PRIVATE KEY` to `END … PRIVATE KEY`), as kit's own redaction does. A bare header, such as a secret scanner's test fixture, failed a skill pack CRITICAL twice (kit-research `100x-engineer-skill-vs-kit`).
