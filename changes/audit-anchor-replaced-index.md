### Fixed

- The audit log stays sealed when two programs write at once. kit could look at its anchor index in the moment another process replaced it, take it for a hard-linked file, and leave that entry unsealed. Every later entry in that log then stayed unsealed until `kit audit anchor` was run by hand. The entries themselves were not lost.
