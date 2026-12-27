# Agent adapters capability map (modules plan, phase 4a)

This map supports the [modules and agent adapters plan](plans/2026-11-03-kit-modules-plan.md) at `f765d2f2`.
It lists every agent environment present under `src/memory/` and marks four capabilities honestly:

- **`built`**: implemented behind the documented interface or verified by active checks.
- **`partial`**: implemented for a subset of functionality (for example, legacy parser exists without the normalized `ImportAdapter`, or hook placement exists without liveness).
- **`missing`**: not implemented.

| Environment | Transcript import | Memory hooks | Gate/config placement | Hook liveness | Notes and source files |
| --- | --- | --- | --- | --- | --- |
| Claude Code | `built` (`ImportAdapter`) | `built` | `built` | `built` | `src/memory/claude-import-adapter.ts`, `src/memory/parser.ts`, `src/memory/install.ts`, `src/agent-config*.ts`. Supports tool capture. |
| Codex CLI | `partial` (`ImportAdapter`, no tool capture) | `built` | `built` | `built` | `src/memory/codex-import-adapter.ts`, `src/memory/codex.ts`, `src/memory/codex-tools.ts`, `src/memory/install.ts`, `src/agent-config-codex-egress.ts`. Message turns are behind `ImportAdapter`; wrapper/nested tool capture stays marked `supportsToolCapture: false`. |
| Gemini CLI | `partial` (`ImportAdapter`, no tool capture) | `missing` | `partial` | `missing` | `src/memory/gemini-import-adapter.ts`, `src/memory/gemini.ts`. Reuses `getGeminiTmpDir` and `isGeminiSessionContext`; `supportsToolCapture: false`. |
| Cursor | `partial` (legacy parser) | `missing` | `partial` | `missing` | `src/memory/cursor.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Cline | `partial` (legacy parser) | `missing` | `partial` | `missing` | `src/memory/cline.ts` (direct DB parser, not yet an `ImportAdapter`). |
| OpenCode | `partial` (legacy parser) | `missing` | `partial` | `missing` | `src/memory/opencode.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Aider | `partial` (legacy parser) | `missing` | `missing` | `missing` | `src/memory/aider.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Amazon Q | `partial` (legacy parser) | `missing` | `missing` | `missing` | `src/memory/amazonq.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Antigravity | `partial` (legacy parser) | `missing` | `missing` | `missing` | `src/memory/antigravity.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Continue | `partial` (legacy parser) | `missing` | `missing` | `missing` | `src/memory/continue.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Droid | `partial` (legacy parser) | `missing` | `missing` | `missing` | `src/memory/droid.ts` (direct DB parser, not yet an `ImportAdapter`). |
| Kiro | `partial` (legacy parser) | `missing` | `missing` | `missing` | `src/memory/kiro.ts` (direct DB parser, not yet an `ImportAdapter`). |

`src/memory/obsidian.ts` is a vault export/source helper rather than a coding-agent harness, so it is tracked outside this harness matrix.

## What Phase 4b and later should do

- Migrate one environment per pull request behind `src/memory/import-contract.ts` without claiming hook or liveness parity where the environment cannot supply it.
- Keep required hook enforcement and liveness verification (`allMemoryHooksLiveness` / `inspectMemoryHooksLiveness`) in the trusted floor.
- Report unsupported capabilities explicitly (matching Codex's `supportsToolCapture: false`).
