# Kit modules packaging decision (phase 6)

This document records the phase 6 decision of the
[kit modules and agent adapters plan](plans/2026-11-03-kit-modules-plan.md)
after phases 0 through 5 merged:

- Memory module boundary: `src/memory/module.ts`, enforced by `src/memory/module-boundary.test.ts` (#1812, #1813, #1815).
- Normalized memory import contract and 12 `ImportAdapter`s: `src/memory/import-contract.ts` and `src/memory/*-import-adapter.ts` (#1816 through #1833).
- Coverage module boundary: `src/coverage/module.ts`, enforced by `src/coverage/module-boundary.test.ts` (#1842).

## Chosen distribution: bundled internal modules

Kit keeps **bundled internal modules** inside `sandstream-kit` rather than splitting
memory, import adapters, or coverage mappings into optional npm packages.

### Comparison

| Criterion | Bundled internal modules (chosen) | Optional separate npm packages |
| --- | --- | --- |
| Boundary enforcement | Tested `module.ts` interfaces + boundary tests (`module-boundary.test.ts`) | Same interfaces plus package-boundary publishing rules |
| Absence & failure semantics | Explicit `ready` / `missing` / `unreadable` / `unsupported` / `corrupt` states | Same states, plus missing-package and version-skew failure modes |
| Install & upgrade experience | Single `sandstream-kit` install (`npx`, global, Docker) with atomic upgrades | Multi-package install, upgrade, and removal matrix for users and CI |
| Runtime dependency floor (ADR-0002) | Preserved at exactly two runtime deps (`smol-toml`, `zod`) | Unchanged per package, but more published artifacts to attest and audit |
| Release maintenance | One package version for core modules; fewer partial-publish failures | Higher version-bump churn (even devDependency changes trigger `verify-published-versions.mjs`) |
| External replaceability | Deferred; existing boundaries allow extraction later if a concrete need arises | Available immediately, with no current consumer requesting separate installs |

### Why not split now

The modules plan's primary goal was trustworthy boundaries and honest absence
behavior, not separate publishing. With `src/memory/module.ts`,
`src/memory/import-contract.ts`, and `src/coverage/module.ts` enforced by tests,
kit gets the architectural isolation without introducing version skew across
multiple user-installed packages.

If a future requirement justifies optional packaging (for example, package size
limits, separate licensing, or a third-party adapter swap), extraction can build
directly on the existing boundaries and must test install, upgrade, removal, and
missing-module behavior against real packed tarballs.

## Placement of remaining capabilities

| Capability | Location | Placement | Security-floor dependency | Effect if absent or unavailable |
| --- | --- | --- | --- | --- |
| MCP transport | `src/mcp-server.ts`, `src/mcp-tools.ts` | Bundled core surface | Core governance retains authority; tool handlers delegate to core modules | MCP clients cannot connect; CLI and hooks continue working normally |
| Browser verification | `src/browser.ts`, `src/commands/browser.ts` | Bundled substrate (**ADR-0005**) | Deterministic local preflight (Playwright/Chrome/CDP); workflow skills sit above kit | `kit browser doctor` reports an explicit blocker; never passes without a reachable strategy |
| Monkey-test | `src/monkey-test*`, `src/commands/monkey-test.ts` | Bundled release-gate surface | Uses browser substrate (ADR-0005) and repo config; not required by `kit check` | Release-gate runs fail or skip explicitly; core `kit check` is unaffected |
| Rig | `src/rig/`, `src/commands/rig.ts` | Bundled substrate (**ADR-0007**) | Frozen input, ingest schema, deterministic adjudication, signed receipts; never calls a model | `kit rig` commands are unavailable; no residual-risk score is claimed |
| Local services | `src/services/`, `src/commands/services.ts` | Bundled internal module | Lease ownership protects other processes; failed stop preserves registry evidence | Service lifecycle commands cannot run; core checks and gates are unaffected |
| Upstream watch | `src/upstream-*`, `scripts/upstream-watch.mjs` | Bundled advisory/maintenance surface | Read-only registry/bot checks; `Other packages` never alters exit code | Drift and open-bot-PR summaries are unavailable; pinned scanner gates still run |
| Usage | `src/usage-report.ts`, `src/commands/usage.ts` | Bundled reporting surface | Reads saved `.kit/runs/` and audit logs; consumes `src/coverage/module.ts` | Reports missing coverage mappings explicitly instead of claiming no check run happened |
| Insight | `src/insight/`, `src/commands/insight.ts` | Bundled reporting surface | Reads local memory store through `src/memory/module.ts`; zero egress | Shows explicit unknown/missing state for unavailable agent stores; core checks are unaffected |

## ADR alignment

- **ADR-0001** (zero-LLM core): unchanged. No model client is imported anywhere in `src/**`.
- **ADR-0002** (minimal runtime dependencies): unchanged (`smol-toml`, `zod`).
- **ADR-0003** (check/coverage isolation): reinforced by `src/coverage/module-boundary.test.ts` (#1842).
- **ADR-0005** (browser substrate owned by kit): unchanged; browser stays bundled in kit.
- **ADR-0006** (`src/utils/**` isolation): unchanged.
- **ADR-0007** (kit owns the rig, never the judgement): unchanged; rig stays bundled in kit.

No ADR needs to be amended or superseded by this decision.

## Verification notes

- Clean install and upgrade contracts continue to run through `sandstream-kit` as one package (CI tests both Node 22 and Linux/Windows shards, plus release publish verification via `scripts/verify-published-versions.mjs`).
- Because no new standalone npm packages are introduced in phase 6, separate optional-package install/upgrade/removal tests are deferred unless a future decision splits one out.
