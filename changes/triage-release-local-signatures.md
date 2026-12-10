### Fixed

- **`kit triage release <file>` reads the signature and checksum files next to a local file, and
  never says "no signature is published" when one is there.** On a local file the signature was
  never looked for, so a `.sig` next to its `SHA256SUMS` was reported as missing. kit now reads the
  checksum lists and signatures beside the file (and beside a `--checksum` file), as it reads them
  beside a URL, and verifies what it can: checksums, minisign and cosign with the key you give. A
  `.sig` is now read by its content: an OpenPGP signature (ASCII-armored, or binary with a packet
  tag) is reported as "signature present, not verified (OpenPGP is not supported)" instead of as a
  failed cosign check. Off GitHub, `<name>_<version>_SHA256SUMS` (HashiCorp's naming) joins the
  checksum list guesses. Found by measuring a HashiCorp-style release layout.
