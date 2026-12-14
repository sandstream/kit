### Added

- **Zig fetch refusal and moving-ref script notes in `gate-bash`.** Refuse remote `zig fetch <url>` installs as foreign sources (fail-closed) and attach a moving-ref note when fetched GitHub scripts use `/main/`, `/master/`, `/HEAD/`, or `/refs/heads/…` instead of a pinned 40-char commit SHA.
