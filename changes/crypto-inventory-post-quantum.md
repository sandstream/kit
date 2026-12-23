### Fixed

- **The crypto inventory lists post-quantum algorithms.** `kit check` and `kit sbom --cbom` did not
  name ML-KEM, ML-DSA or SLH-DSA, so a project that had begun to move did not show it, and Java's
  `Signature.getInstance("ML-DSA")` was listed as quantum-vulnerable DSA.
- `crypto.createDiffieHellmanGroup("modp2")`, a 1024-bit group, is listed as broken, as
  `getDiffieHellman("modp2")` already was.
