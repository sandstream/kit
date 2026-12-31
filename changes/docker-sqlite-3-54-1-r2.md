### Security

- Raised the `Dockerfile` Alpine 3.24 `sqlite-libs` floor from `3.54.1-r1` to `3.54.1-r2` to fix `CVE-2026-154739` and `CVE-2026-154740` (FTS5 heap buffer overflows) and invalidate cached vulnerable layers.
