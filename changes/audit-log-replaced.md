### Fixed

- kit waits a moment when another process is replacing its audit log index, instead of looking 20 times at once and giving up. On a busy computer that could leave one entry unsealed, and every later entry in the same log too.
