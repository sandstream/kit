### Added

- **`kit agent-config --broker-gate` writes the signed scope into Claude Code's sandbox.** The hosts of
  a verified `[scope].egress` go to `sandbox.network.allowedDomains`, so programs that open their own
  sockets meet the same list as `gate-egress`. An unsigned or changed scope writes nothing, and an
  entry the scope does not cover is named, not removed. Codex keeps its default, no network; other
  harnesses are not covered (`src/agent-config-network.ts`).
