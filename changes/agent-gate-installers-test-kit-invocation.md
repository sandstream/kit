### Fixed

- **Compute `kitGateInvocation()` on demand in `agent-gate-installers.test.ts`.** Caching the
  invocation at module load time flaked CI shards whenever another test in the same shard created
  `~/.kit/bin/kit` between module load and test execution, switching `kitGateInvocation()` from the
  `node ...` fallback to the wrapper (matching `agent-gate-contracts.test.ts`).
