# Agent adapters capability map (modules plan, phase 4a–4k)

This map supports the [modules and agent adapters plan](plans/2026-11-03-kit-modules-plan.md) at `87fed550`.
All **12 agent environments** under `src/memory/` now have an `ImportAdapter` behind `src/memory/import-contract.ts`:

- **`built`**: implemented behind the documented interface or verified by active checks.
- **`partial`**: implemented for a subset of functionality (for example, `ImportAdapter` supports message turns with `supportsToolCapture: false`, or gate placement exists without memory hooks/liveness).
- **`missing`**: not implemented.

| Environment | Transcript import | Memory hooks | Gate/config placement | Hook liveness | Notes and source files |
| --- | --- | --- | --- | --- | --- |
| Claude Code | `built` (`ImportAdapter`, tool capture) | `built` | `built` | `built` | `src/memory/claude-import-adapter.ts` (#1816), `src/memory/parser.ts`, `src/memory/install.ts`, `src/agent-config*.ts`. |
| Codex CLI | `partial` (`ImportAdapter`, no tool capture) | `built` | `built` | `built` | `src/memory/codex-import-adapter.ts` (#1817), `src/memory/codex.ts`, `src/memory/codex-tools.ts`, `src/memory/install.ts`, `src/agent-config-codex-egress.ts`. |
| Gemini CLI | `partial` (`ImportAdapter`, no tool capture) | `missing` | `partial` | `missing` | `src/memory/gemini-import-adapter.ts` (#1819), `src/memory/gemini.ts`. |
| Antigravity (`agy`) | `partial` (`ImportAdapter`, no tool capture) | `missing` | `built` | `partial` (`PreToolUse` gate) | `src/memory/antigravity-import-adapter.ts` (#1820), `src/agent-gate-contracts.ts` (`antigravityGate`), `src/antigravity-gate-liveness.ts`, `src/gate-ask.ts` (`--format antigravity`). `SessionStart`/`SessionEnd` memory hooks remain unbuilt because Antigravity is closed-source and `hooks.md` does not document them. |
| Cursor | `partial` (`ImportAdapter`, no tool capture) | `missing` | `partial` | `missing` | `src/memory/cursor-import-adapter.ts` (#1821), `src/memory/cursor.ts`. |
| Cline | `partial` (`ImportAdapter`, no tool capture) | `missing` | `partial` | `missing` | `src/memory/cline-import-adapter.ts` (#1822), `src/memory/cline.ts`. |
| OpenCode | `partial` (`ImportAdapter`, no tool capture) | `missing` | `partial` | `missing` | `src/memory/opencode-import-adapter.ts` (#1825), `src/memory/opencode.ts`. |
| Aider | `partial` (`ImportAdapter`, no tool capture) | `missing` | `missing` | `missing` | `src/memory/aider-import-adapter.ts` (#1827), `src/memory/aider.ts`. |
| Amazon Q | `partial` (`ImportAdapter`, no tool capture) | `missing` | `missing` | `missing` | `src/memory/amazonq-import-adapter.ts` (#1830), `src/memory/amazonq.ts`. |
| Continue.dev | `partial` (`ImportAdapter`, no tool capture) | `missing` | `missing` | `missing` | `src/memory/continue-import-adapter.ts` (#1831), `src/memory/continue.ts`. |
| Factory Droid | `partial` (`ImportAdapter`, no tool capture) | `missing` | `missing` | `missing` | `src/memory/droid-import-adapter.ts` (#1832), `src/memory/droid.ts`. |
| AWS Kiro CLI | `partial` (`ImportAdapter`, no tool capture) | `missing` | `missing` | `missing` | `src/memory/kiro-import-adapter.ts` (#1833), `src/memory/kiro.ts`. |

`src/memory/obsidian.ts` is a vault export/source helper rather than a coding-agent harness, so it is tracked outside this harness matrix.

## Remaining gaps

- Tool-call capture behind `ImportAdapter` is currently implemented for Claude Code only; the other 11 adapters explicitly report `supportsToolCapture: false`.
- Antigravity (`agy`) has `ImportAdapter` and gate placement (`--format antigravity`), while memory hooks and hook liveness are still missing.
- Keep required hook enforcement and liveness verification (`allMemoryHooksLiveness` / `inspectMemoryHooksLiveness`) in the trusted floor.
