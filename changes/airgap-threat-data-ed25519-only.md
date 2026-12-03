### Fixed

- **An air-gap threat-data bundle is refused unless the trusted key is Ed25519.** The trusted key
  (`KIT_THREAT_DATA_PUBKEY`) was documented as Ed25519, but the key type was never checked, and
  `node:crypto` verifies RSA and ECDSA signatures with the same call. So a bundle signed with a
  1024-bit RSA key was accepted. kit now reads the key's type before it checks the signature, and
  refuses any other type (`unsupported`, with the type named), so `kit scan` refuses to run, as for
  any rejected bundle. Found while measuring kit's RSA use for kit-research
  `rsa-2048-ai-lab-rumor-vs-kit`.
