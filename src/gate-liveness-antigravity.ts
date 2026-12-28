/**
 * Antigravity (`agy`) PreToolUse gate liveness row for `kit check`.
 *
 * Reuses `antigravityGate(cwd)` from `src/agent-gate-contracts.ts` so `kit check`
 * flags a repo that has `.agents/` when `kit-install-gate` is missing or turned
 * off in `.agents/hooks.json`.
 *
 * Note: Antigravity is closed-source and `hooks.md` does not document Claude/Codex
 * style `SessionStart`/`SessionEnd` memory hooks, so this checks the verified
 * `PreToolUse` gate only.
 */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { antigravityGate } from "./agent-gate-contracts.js";
import type { SecurityCheckResult } from "./security-types.js";

const NAME = "antigravity install-gate liveness";

export function antigravityGateLiveness(cwd: string): SecurityCheckResult | undefined {
  if (!existsSync(join(cwd, ".agents"))) return undefined;
  const gate = antigravityGate(cwd);
  if ("command" in gate) {
    return {
      name: NAME,
      category: "exposure",
      status: "pass",
      detail: "kit-install-gate is enabled in .agents/hooks.json",
    };
  }
  return {
    name: NAME,
    category: "exposure",
    status: "warn",
    severity: "medium",
    detail: gate.problem,
    suggestion: "Run `kit agent-config` to wire kit's PreToolUse gate in .agents/hooks.json",
  };
}
