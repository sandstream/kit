### Added

- **`kit check` names the type and size of each SSH key in `~/.ssh`, and warns on RSA under 3072
  bits.** kit read a key's passphrase state but never its type or size, so a 1024-bit RSA key was
  listed the same way as an Ed25519 key. The new row `SSH key types and sizes in the home
  directory` reads every private key there, with or without a passphrase, from its public parts
  only (the clear public key of an OpenSSH key file, an unencrypted PEM key, or the `.pub` beside
  an encrypted one), and warns on RSA under 3072 bits, NSA's stopgap minimum and the owner's floor.
  It is a warning, not a failure. Found by kit-research `rsa-2048-ai-lab-rumor-vs-kit`.
