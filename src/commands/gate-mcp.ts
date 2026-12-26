/**
 * `kit gate-mcp`: PreToolUse gate for MCP tools (src/gate-mcp.ts decides). It refuses key material in
 * the arguments and a forge tool that merges or approves, and a payload it cannot read. Deny is exit
 * 2 with the reason on stderr, and an audit row; the reason never holds a value from the input.
 *
 * A shell command in the arguments (src/gate-mcp-commands.ts) then goes through every rule of
 * `gate-bash`, triage of what it installs included, and is refused in the same words.
 */
import { auditGateDeny, gateDeny, gateEachCommand, readHookPayload } from "./gate.js";

export async function cmdGateMcp(): Promise<boolean> {
  const payload = await readHookPayload(true);
  // Loaded here: every gate verb loads this file, and only this one needs the detectors.
  const { mcpGateRefusal } = await import("../gate-mcp.js");
  const why = mcpGateRefusal(payload);
  if (why === null) {
    const { mcpCallCommands } = await import("../gate-mcp-commands.js");
    const { tool_name: tool, tool_input: input } = (payload ?? {}) as Record<string, unknown>;
    const commands = mcpCallCommands(String(tool), input);
    if (commands.length > 0) await gateEachCommand(commands, payload);
    return true;
  }
  await auditGateDeny("gate-mcp", why, payload);
  return await gateDeny("mcp-gate", why);
}
