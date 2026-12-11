### Fixed

- Exit 0 after writing a `{"decision": "deny"}` verdict in `kit gate-bash --format antigravity` so Antigravity workspace hooks enforce the denial instead of treating a non-zero exit code as a hook failure and failing open.
