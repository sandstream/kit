/**
 * A harness's file-read tool, aimed at a credential file, as `gate-bash` receives it.
 *
 * `gate-bash` reads shell commands, and refuses `cat ~/.ssh/id_ed25519` (`install-gate-token-reads`),
 * but a harness that sends every tool call to the gate also sends its read tool, which prints the
 * same file with no shell at all. kit-research `ai-security-fundamentals-vs-kit` measured a `Read`
 * of `~/.ssh/id_ed25519` and of `~/.aws/credentials` passing every kit gate with exit 0.
 *
 * The read tools read here, and where their path sits:
 *   - Claude Code `Read` (`tool_input.file_path`). kit's `gate-bash` matcher is `Bash|PowerShell`,
 *     so Claude Code sends `Read` here only under a wider matcher; its floor is the `Read(...)`
 *     deny rules `kit agent-config` writes (`agent-config-strict`);
 *   - Gemini CLI `read_file` (`file_path`, older `absolute_path`) and `read_many_files` (`paths`),
 *     which reach the gate because kit wires it with the empty matcher (every tool);
 *   - Cline `read_file` / `read_files` under `preToolUse.parameters` (`path`, `paths`,
 *     `file_paths`); Cline's PreToolUse hook runs for every tool.
 *
 * A path is a credential file by `isCredentialFile`: forge-token files and home credential stores.
 * Pure.
 */
import { isCredentialFile } from "./install-gate-credential-files.js";
import type { Refusal } from "./install-gate-next-step.js";
import { credentialStoreRefusal } from "./install-gate-token-reads.js";
import { orchestrationRefusal } from "./orchestration-mcp-tools.js";

const READ_TOOLS = new Set(["Read", "read_file", "read_many_files", "read_files"]);
const PATH_KEYS = ["file_path", "absolute_path", "filePath", "path", "paths", "file_paths"];

type Payload = {
  tool_name?: unknown;
  tool_input?: Record<string, unknown>;
  preToolUse?: { toolName?: unknown; parameters?: Record<string, unknown> };
};

/** The paths a read-tool call opens; empty for any other tool call. */
export function readToolPaths(payload: unknown): string[] {
  if (!payload || typeof payload !== "object") return [];
  const p = payload as Payload;
  const tool = p.tool_name ?? p.preToolUse?.toolName;
  const input = p.tool_input ?? p.preToolUse?.parameters;
  if (typeof tool !== "string" || !READ_TOOLS.has(tool) || !input) return [];
  const values = PATH_KEYS.flatMap((key) => {
    const value = input[key];
    return Array.isArray(value) ? (value as unknown[]) : [value];
  });
  return values.filter((v): v is string => typeof v === "string" && v !== "");
}

/** The refusal for a read tool that opens a credential file, or null. */
export function readToolRefusal(payload: unknown): Refusal | null {
  const file = readToolPaths(payload).find(isCredentialFile);
  if (!file) return null;
  const tool = (payload as Payload).tool_name ?? (payload as Payload).preToolUse?.toolName;
  return credentialStoreRefusal(`${String(tool)} ${file}`);
}

/**
 * The refusal `gate-bash` makes before it reads a shell command: an MCP tool that starts or steers
 * another agent (`orchestration-mcp-tools`), then a read tool on a credential file. Null otherwise.
 */
export function toolCallRefusal(payload: unknown): Refusal | null {
  const nested = orchestrationRefusal(payload);
  if (nested) return { reason: nested, refusal: "nested agent through an MCP tool" };
  return readToolRefusal(payload);
}
