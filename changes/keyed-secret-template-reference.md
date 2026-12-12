### Fixed

- **A `keyed-secret` value that is only a template reference is no longer reported as a secret.**
  `data-edge-key="${esc(key)}"` in a JS template literal, `API_TOKEN="${UPSTREAM_API_TOKEN}"` and
  `password: '{{ vault_db_password }}'` hold no credential; the value is resolved elsewhere. An
  installed diagram skill had 12 such lines in 4 files, and `kit agent-audit` reported each file as
  a plaintext secret in every skill directory it was copied to (16 of 51 failing rows). A literal
  beside the reference still counts, and redaction still masks the value. Found by kit-research
  `archify-vs-kit`.
