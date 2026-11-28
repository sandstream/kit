import { lstatSync } from "node:fs";
import { resolve } from "node:path";
import { sanitizeDisplayText } from "../display-text.js";
import { readMcpPin, saveMcpPin, type McpPin } from "../mcp-pins.js";
import {
  mcpToolFindings,
  observeMcpToolManifest,
  triageMcpTools,
  type McpToolFinding,
  type McpTriageResult,
} from "../mcp-triage.js";
import { readRegularFileBytesIfPresent } from "../upstream-safe-read.js";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";
import { parseJsonValue } from "../utils/json-object.js";

const LIMIT = 8 * 1024 * 1024;

function readManifest(path: string): ReturnType<typeof observeMcpToolManifest> {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat?.isFile())
    return { tools: [], issues: ["Expected an existing regular manifest file."] };
  const bytes = readRegularFileBytesIfPresent(path, LIMIT, stat);
  if (!bytes) return { tools: [], issues: ["The manifest changed during the read."] };
  const parsed = parseJsonValue(bytes, LIMIT);
  if ("issues" in parsed)
    return { tools: [], issues: parsed.issues.slice(0, 1).map((item) => item.message) };
  return observeMcpToolManifest(parsed.value);
}

function showFindings(findings: McpToolFinding[]): void {
  for (const finding of findings) {
    const tag =
      finding.confidence === "high" ? `${c.red}[HIGH]${c.reset}` : `${c.yellow}[heur]${c.reset}`;
    const { tool, field, label } = finding;
    console.log(
      `  ${tag} ${sanitizeDisplayText(tool)} · ${sanitizeDisplayText(field)}: ${sanitizeDisplayText(label)}`,
    );
  }
}

function refuseCoverage(issues: string[]): false {
  console.error(`${c.red}MCP manifest coverage is unverified.${c.reset}`);
  for (const issue of issues) console.error(`  ${issue}`);
  return false;
}

function showResult(result: McpTriageResult): void {
  console.log(
    `${c.bold}MCP triage: ${sanitizeDisplayText(result.server)}${c.reset} (${result.toolCount} tools)`,
  );
  if (result.findings.length === 0)
    console.log(`  ${c.green}✓ no tool-poisoning patterns${c.reset}`);
  else showFindings(result.findings);
  const driftMsg: Record<McpTriageResult["drift"], string> = {
    new: `${c.dim}new server. No prior pin.${c.reset}`,
    unchanged: `${c.green}✓ tool set unchanged since pin${c.reset}`,
    changed: `${c.red}✗ RUG-PULL: tool set changed since pin${c.reset}`,
    "legacy-pin": `${c.yellow}! pin predates title, annotation and output-schema coverage. Review and re-pin with --pin.${c.reset}`,
    unknown: `${c.dim}drift unknown${c.reset}`,
  };
  console.log(`  ${driftMsg[result.drift]}`);
  console.log(`  ${c.dim}hash ${result.toolsetHash.slice(0, 16)}…${c.reset}`);
}

async function acceptPin(
  root: string,
  result: McpTriageResult,
  existing: McpPin | undefined,
): Promise<boolean> {
  if (result.findings.some((finding) => finding.confidence === "high")) {
    console.error(`${c.red}MCP pin refused. Review the high-confidence findings.${c.reset}`);
    return false;
  }
  try {
    await saveMcpPin(root, result.server, existing, {
      hash: result.toolsetHash,
      toolCount: result.toolCount,
      pinnedAt: new Date().toISOString(),
    });
  } catch {
    console.error(
      `${c.red}Could not update the MCP pin. Check the pin file and any pending update before retrying.${c.reset}`,
    );
    return false;
  }
  console.log(`  ${c.green}✓ pinned${c.reset}`);
  return true;
}

/** Compare a local static tool manifest. No server or tool is called. */
export async function cmdTriageMcp(args: string[]): Promise<boolean> {
  const server = args.find(
    (arg, index) =>
      !arg.startsWith("--") && args[index - 1] !== "--tools" && args[index - 1] !== "--env",
  );
  const file = flagValue(args, "--tools");
  if (!server || !file || file.startsWith("--")) {
    console.error(
      `${c.red}usage: kit triage mcp <server> --tools <manifest.json> [--pin]${c.reset}`,
    );
    return false;
  }
  const root = process.cwd();
  let manifest: ReturnType<typeof readManifest>;
  try {
    manifest = readManifest(resolve(root, file));
  } catch {
    return refuseCoverage(["The manifest could not be read safely."]);
  }
  if (manifest.issues.length > 0) {
    showFindings(mcpToolFindings(manifest.tools));
    return refuseCoverage(manifest.issues);
  }
  if (manifest.tools.length === 0) {
    console.error(`${c.red}The complete manifest contains no tool definitions.${c.reset}`);
    return false;
  }
  let existing: McpPin | undefined;
  try {
    existing = readMcpPin(root, server);
  } catch {
    showFindings(mcpToolFindings(manifest.tools));
    console.error(
      `${c.red}MCP pin is unverified. The existing pin file could not be read safely.${c.reset}`,
    );
    return false;
  }
  const result = triageMcpTools(server, manifest.tools, existing?.hash);
  showResult(result);
  if (hasFlag(args, "--pin")) return acceptPin(root, result, existing);
  if (!result.passed)
    console.error(`${c.red}✗ MCP triage failed. Review the findings and pin status.${c.reset}`);
  return result.passed;
}
