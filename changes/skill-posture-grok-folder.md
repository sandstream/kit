### Fixed

- **`kit agent-audit`'s `skill posture: folders not read` warning also names `.grok/skills`.** A
  skill installed there, the first path some skills' install instructions give, was absent from the
  audit with nothing said, like the `.cursor/skills` and `.github/skills` cases. The folder is named
  with its harness (Grok) and skill count; it is still not read, and the exit code does not change.
  Found by the kit-research note `ub-mode-vs-kit`.
