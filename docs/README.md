# Documentation Index

Navigation index for `docs/`. For quick start and overview, see the root [README.md](../README.md).

## Core Reference & CLI

- [COMMANDS.md](./COMMANDS.md) — CLI command reference: start here, then one `COMMANDS_<AREA>.md` page per area
- [CONFIGURATION.md](./CONFIGURATION.md) — `.kit.toml` configuration sections and schema
- [FEATURES.md](./FEATURES.md) — Detailed feature guide and stability overview
- [CLI_STABILITY.md](./CLI_STABILITY.md) — Command stability tiers and compatibility guarantees
- [CLI_RUNTIME.md](./CLI_RUNTIME.md) — Runtime architecture and startup model
- [API_STABILITY_AND_VERSIONING.md](./API_STABILITY_AND_VERSIONING.md) — Versioning, LTS, and SDK stability
- [INSPECTION_COMMANDS.md](./INSPECTION_COMMANDS.md) — Read-only inspection and audit commands
- [FINDING_EVIDENCE.md](./FINDING_EVIDENCE.md) — Per-check source evidence and coverage rules
- [PLATFORM_SUPPORT.md](./PLATFORM_SUPPORT.md) — Linux, macOS, WSL2, and native Windows support
- [GLOSSARY.md](./GLOSSARY.md) — Terminology and concepts
- [MIGRATION_GUIDE.md](./MIGRATION_GUIDE.md) — Upgrading between major releases
- [ENV_FUELING.md](./ENV_FUELING.md) — Zero-touch environment bootstrap for ephemeral/cloud workspaces
- [SERVICES.md](./SERVICES.md) — Local service registry and lifecycle management
- [PR_WORKER.md](./PR_WORKER.md) — Schedule the pull request worker on your computer

## Security, Governance & Verification

- [THREAT_MODEL.md](./THREAT_MODEL.md) — Trust boundaries, attacker models, and honest limits
- [ENFORCEMENT_AND_AUDIT.md](./ENFORCEMENT_AND_AUDIT.md) — Enforcement gates, exec-broker, and hash-chained audit logs
- [CONTROL_PLANE.md](./CONTROL_PLANE.md) — Signed org policy, RBAC, and offline control plane
- [POLICY.md](./POLICY.md) — `.kit-policy.toml` and `[policy.agent_writes]`
- [INSTALL_GATE.md](./INSTALL_GATE.md) — PreToolUse package-install and command gating
- [INCOMING_TRUST.md](./INCOMING_TRUST.md) — Untrusted artifact staging and verification
- [INSTRUCTION_SCAN.md](./INSTRUCTION_SCAN.md) — Scanning agent instruction files for injection/exfil
- [AUDIT_ATTESTATION.md](./AUDIT_ATTESTATION.md) — Signed receipts and external verification
- [PR_REVIEW_RECEIPT.md](./PR_REVIEW_RECEIPT.md) — Cryptographic PR review receipts
- [AGENT_REVIEW_GATE.md](./AGENT_REVIEW_GATE.md) — Protected paths, wide lane, and owner-merge rules
- [OWASP_2025.md](./OWASP_2025.md) — Mapping kit controls to OWASP Top 10
- [AIR_GAP.md](./AIR_GAP.md) — Offline and air-gapped operation
- [LOCAL_FIRST_GATE.md](./LOCAL_FIRST_GATE.md) — Local-first verification gates
- [ZERO_LLM_CONTRACT.md](./ZERO_LLM_CONTRACT.md) — Zero-LLM core invariant (ADR-0001)
- [EXTERNAL_FINDINGS.md](./EXTERNAL_FINDINGS.md) — Ingesting third-party cloud/scanner findings
- [GITLEAKS_RULES.md](./GITLEAKS_RULES.md) — Vendored Gitleaks rule set and ReDoS guardrails
- [SEMGREP-GATE.md](./SEMGREP-GATE.md) — Semgrep gate wrapper and rule packs
- [ALPINE_SOURCES.md](./ALPINE_SOURCES.md) — Alpine package provenance checks
- [BROWSER_SCRIPTS.md](./BROWSER_SCRIPTS.md) — Browser script verification checks
- [VERIFY.md](./VERIFY.md) — Verification workflow guide
- [VERIFY_PULL.md](./VERIFY_PULL.md) — Verifying pull requests
- [MONKEY_TEST.md](./MONKEY_TEST.md) — End-to-end adversarial/monkey testing guide

## Quality, Standards & Performance

- [STANDARDS.md](./STANDARDS.md) — Development standards gate overview
- [CODE_METRICS.md](./CODE_METRICS.md) — Complexity, file length, duplication, and suppression ratchets
- [PERFORMANCE_AND_DIAGNOSTICS.md](./PERFORMANCE_AND_DIAGNOSTICS.md) — Benchmarking and diagnostics
- [CI_AND_GIT_HOSTS.md](./CI_AND_GIT_HOSTS.md) — GitHub Actions, GitLab CI, and git host integration
- [RELEASING.md](./RELEASING.md) — Release checklist, changelog assembly, and OIDC publishing
- [MODULES_BASELINE.md](./MODULES_BASELINE.md) — Phase 0 module boundary baseline
- [DATA_FLOW.md](./DATA_FLOW.md) — Data flows across CLI, MCP, memory, and vaults
- [PLAN_TRACKING.md](./PLAN_TRACKING.md) — How plans in `docs/plans/` are tracked in PAL

## Memory, MCP & Skills

- [MEMORY.md](./MEMORY.md) — Local SQLite + FTS5 memory store and PAL
- [MEMORY_CLAIMS.md](./MEMORY_CLAIMS.md) — Claiming and renewing Pending Action Ledger items
- [MEMORY_SHARED.md](./MEMORY_SHARED.md) — Opt-in shared memory sync
- [MEMORY_TOOL_EVIDENCE.md](./MEMORY_TOOL_EVIDENCE.md) — Tool request/result capture in memory
- [MEMORY_TRUST.md](./MEMORY_TRUST.md) — Quarantine, injection filtering, and trust boundaries
- [MCP_TOOLS_GUIDE.md](./MCP_TOOLS_GUIDE.md) — Using kit over stdio MCP
- [MCP_TOOLS_REFERENCE.md](./MCP_TOOLS_REFERENCE.md) — MCP tool input/output reference
- [SKILLS_ARCHITECTURE.md](./SKILLS_ARCHITECTURE.md) — Skills architecture and linting
- [TEAM_MANAGEMENT_API.md](./TEAM_MANAGEMENT_API.md) — Experimental team/RBAC design notes

## Plugins & Adapters

- [GETTING_STARTED_PLUGINS.md](./GETTING_STARTED_PLUGINS.md) — Installing and configuring plugins
- [PLUGIN_DEVELOPMENT.md](./PLUGIN_DEVELOPMENT.md) — Building a kit plugin
- [PLUGIN_DOCUMENTATION_REFERENCE.md](./PLUGIN_DOCUMENTATION_REFERENCE.md) — Plugin README/docs template reference
- [PLUGIN_DOCUMENTATION_STANDARDS.md](./PLUGIN_DOCUMENTATION_STANDARDS.md) — Documentation standards for plugins
- [PLUGIN_PUBLISHING_CHECKLIST.md](./PLUGIN_PUBLISHING_CHECKLIST.md) — Checklist for publishing a plugin
- [EXAMPLE_PLUGIN_README.md](./EXAMPLE_PLUGIN_README.md) — Example plugin README
- [ADAPTER_GUIDE.md](./ADAPTER_GUIDE.md) — Service adapter authoring guide
- [ADAPTER_PATTERNS.md](./ADAPTER_PATTERNS.md) — Reusable adapter patterns
- [CUSTOM_ADAPTERS.md](./CUSTOM_ADAPTERS.md) — Adding custom service adapters

## Architecture Decisions, Plans & Specs

- [adr/](./adr) — Architecture Decision Records (ADR-0001 through ADR-0014)
- [plans/](./plans) — Active and completed implementation plans
- [specs/](./specs) — Design specifications
