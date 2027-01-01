### Fixed

- `kit check` row `SSH key types and sizes in the home directory`: a DSA key now warns. It passed before, at any size, although NIST disallows DSA for signing. The advice for a weak key now names ECDSA P-384 and RSA 3072 or larger instead of Ed25519, because NIST allows no new Ed25519 signature after 2027. An Ed25519 key you already have is not flagged.
- `kit check` row `crypto inventory`: the size of a Diffie-Hellman key made with Node's `generateKeyPair("dh", …)` is now read from `primeLength` or the group name. A 1024-bit key was listed without a size and not counted as broken.
