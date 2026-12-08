### Fixed

- **`kit skill test` and `kit triage skill` now fail an unquoted frontmatter value that holds ": ".**
  `description: Use when: the user asks` is invalid YAML, because the colon and space start a
  mapping inside a plain scalar, and a harness may refuse to load the skill. Both validators passed
  it. `contract` now fails, and triage reports it as critical, with a hint to quote the value.
  Quoted values, block scalars (`|`, `>`) and URLs such as `https://x` still pass. The size that
  `kit triage skill` reports for a `SKILL.md` is now its UTF-8 byte length, not its character count.
  Found by kit-research `extract-taste-skill-vs-kit`.
