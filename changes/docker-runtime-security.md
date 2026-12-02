### Security

- The Docker image requires OpenSSL 3.5.10-r0 and BusyBox 1.37.0-r32 or later. These floors replace cached layers affected by CVE-2026-124709, CVE-2026-107494, and CVE-2026-140044.
- The Docker image uses tar 8.0.5 with npm 11.21.1 to fix CVE-2026-140252. The image build verifies that npm can pack and install a local package as the runtime user.
