### Security

- **The Docker image requires OpenSSL 3.5.9-r2.** The floor was `libssl3>=3.5.9-r1` and `libcrypto3>=3.5.9-r1`, so a cached layer kept 3.5.9-r1, which is inside CVE-2026-124709 (a QUIC server that rejects a peer-opened stream may retain it; high). The image scan failed on every pull request from 1 December 2026. The floors are now 3.5.9-r2.
