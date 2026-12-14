---
type: minor
---
Refuse remote `zig fetch <url>` installs as foreign sources (fail-closed) and emit a moving-ref note when fetched GitHub scripts use `/main/`, `/master/`, `/HEAD/`, or `/refs/heads/…` instead of a pinned 40-char commit SHA.
