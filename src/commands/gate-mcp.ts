/**
 * `kit gate-mcp`: PreToolUse gate for MCP tools (src/gate-mcp.ts decides). It refuses key material in
 * the arguments and a forge tool that merges or approves, and a payload it cannot read. Deny is exit
 * 2 with the reason on stderr, and an audit row; the reason never holds a value from the input.
 */
import { auditGateDeny, gateDeny, readHookPayload, sessionIdOf } from "./gate.js";

export async function cmdGateMcp(): Promise<boolean> {
  const payload = await readHookPayload(true);
  // Loaded here: every gate verb loads this file, and only this one needs the detectors.
  const { mcpGateRefusal } = await import("../gate-mcp.js");
  const why = mcpGateRefusal(payload);
  if (why === null) return true;
  await auditGateDeny("gate-mcp", why, sessionIdOf(payload));
  return await gateDeny("mcp-gate", why);
}
