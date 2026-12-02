### Fixed

- **`kit agent-audit`'s Codex `approvals off` row now suggests only the setting that clears it.** For a layer with `approval_policy = "never"` it said `set approval_policy = "on-request", or keep sandbox_mode = "workspace-write" or stricter`; a layer that already had `sandbox_mode = "read-only"` met the second half and kept the row, so following the advice changed nothing. The suggestion is now `set approval_policy = "on-request"`. The row and its severity are unchanged. Found by kit-research `redamon-vs-kit` (E2).
