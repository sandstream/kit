import { lstatSync } from "node:fs";
import { resolve } from "node:path";
import { sanitizeDisplayText } from "../display-text.js";
import {
  classifyInstructionsDrift,
  extractServerInstructions,
  hashInstructions,
  instructionsFindings,
  type InstructionsDrift,
} from "../mcp-instructions.js";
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
const USAGE = "usage: kit triage mcp <server> --tools <manifest.json> [--init <init.json>] [--pin]";
const fileFlags = new Set(["--tools", "--init", "--env"]);

type InputDocument = { value: unknown } | { issues: string[] };
type InstructionObservation = { text?: string; issues: string[] };

function readInput(path: string, input: string): InputDocument {
  try {
    const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (!stat?.isFile()) return { issues: [`Expected an existing regular ${input} file.`] };
    const bytes = readRegularFileBytesIfPresent(path, LIMIT, stat);
    if (!bytes) return { issues: [`The ${input} file changed during the read.`] };
    const parsed = parseJsonValue(bytes, LIMIT);
    if ("issues" in parsed)
      return { issues: parsed.issues.slice(0, 1).map((item) => `${input}: ${item.message}`) };
    return { value: parsed.value };
  } catch {
    return { issues: [`The ${input} file could not be read safely.`] };
  }
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const envelopeFields = ["jsonrpc", "id", "error"];

function badEnvelope(record: Record<string, unknown>): boolean {
  if (!envelopeFields.some((field) => Object.hasOwn(record, field))) return false;
  const id = record.id;
  return (
    record.jsonrpc !== "2.0" ||
    (typeof id !== "string" && (typeof id !== "number" || !Number.isFinite(id))) ||
    Object.hasOwn(record, "error")
  );
}

function instructionPayload(value: unknown): Record<string, unknown> | null | undefined {
  if (!object(value)) return undefined;
  if (!Object.hasOwn(value, "result"))
    return envelopeFields.some((field) => Object.hasOwn(value, field)) ? null : value;
  if (badEnvelope(value) || !object(value.result) || Object.hasOwn(value, "instructions"))
    return null;
  const result = value.result;
  if ([...envelopeFields, "result"].some((field) => Object.hasOwn(result, field))) return null;
  return result;
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function inputPath(value: string | undefined): value is string {
  return value !== undefined && value !== "" && !value.startsWith("--");
}

function completeInitialize(result: Record<string, unknown>): boolean {
  const { protocolVersion, capabilities, serverInfo } = result;
  return (
    nonempty(protocolVersion) &&
    object(capabilities) &&
    object(serverInfo) &&
    nonempty(serverInfo.name) &&
    nonempty(serverInfo.version)
  );
}

function observeInstructions(value: unknown): InstructionObservation {
  const result = instructionPayload(value);
  if (result === null) return { issues: ["Expected one unambiguous initialize result."] };
  if (!result) return { issues: [] };
  if (Object.hasOwn(result, "instructions")) {
    const text = result.instructions;
    if (typeof text !== "string" || /[\uD800-\uDFFF]/u.test(text))
      return { issues: ["Expected valid text in the initialize instructions."] };
  } else if (!completeInitialize(result)) {
    return { issues: [] };
  }
  return { text: extractServerInstructions(result), issues: [] };
}

function readInstructions(path: string): InstructionObservation {
  const input = readInput(path, "initialize result");
  if ("issues" in input) return input;
  const observed = observeInstructions(input.value);
  return observed.text === undefined && observed.issues.length === 0
    ? { issues: ["The initialize file did not establish the server instructions."] }
    : observed;
}

function collectInputs(root: string, toolsPath: string, initPath?: string) {
  const input = readInput(resolve(root, toolsPath), "manifest");
  const manifest = "value" in input ? observeMcpToolManifest(input.value) : { tools: [], ...input };
  const embedded: InstructionObservation =
    "value" in input ? observeInstructions(input.value) : { issues: [] };
  const separate: InstructionObservation = initPath
    ? readInstructions(resolve(root, initPath))
    : { issues: [] };
  const texts = new Set([embedded.text, separate.text].filter((text) => text !== undefined));
  const issues = [...manifest.issues, ...embedded.issues, ...separate.issues];
  if (texts.size > 1)
    issues.push("The manifest and initialize file contain different instructions.");
  return {
    ...manifest,
    issues,
    instructions: separate.text ?? embedded.text,
    instructionFindings: [...texts].flatMap(instructionsFindings),
  };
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

const instructionsDriftText: Record<InstructionsDrift, string> = {
  new: `${c.dim}server instructions: no prior pin${c.reset}`,
  unchanged: `${c.green}✓ server instructions unchanged since pin${c.reset}`,
  changed: `${c.red}✗ RUG-PULL: server instructions changed since pin${c.reset}`,
  "not-pinned": `${c.yellow}! server instructions not pinned yet. Review and re-pin with --pin.${c.reset}`,
  "not-read": `${c.yellow}! server instructions not read. Pass the initialize result with --init <file>.${c.reset}`,
};

function showResult(
  result: McpTriageResult,
  findings: McpToolFinding[],
  instructionsDrift: InstructionsDrift,
): void {
  console.log(
    `${c.bold}MCP triage: ${sanitizeDisplayText(result.server)}${c.reset} (${result.toolCount} tools)`,
  );
  if (findings.length === 0) console.log(`  ${c.green}✓ no tool-poisoning patterns${c.reset}`);
  else showFindings(findings);
  const driftMsg: Record<McpTriageResult["drift"], string> = {
    new: `${c.dim}new server. No prior pin.${c.reset}`,
    unchanged: `${c.green}✓ tool set unchanged since pin${c.reset}`,
    changed: `${c.red}✗ RUG-PULL: tool set changed since pin${c.reset}`,
    "legacy-pin": `${c.yellow}! pin predates title, annotation and output-schema coverage. Review and re-pin with --pin.${c.reset}`,
    unknown: `${c.dim}drift unknown${c.reset}`,
  };
  console.log(`  ${driftMsg[result.drift]}`);
  console.log(`  ${instructionsDriftText[instructionsDrift]}`);
  console.log(`  ${c.dim}hash ${result.toolsetHash.slice(0, 16)}…${c.reset}`);
}

async function acceptPin(
  root: string,
  result: McpTriageResult,
  existing: McpPin | undefined,
  findings: McpToolFinding[],
  instructions: string | undefined,
): Promise<boolean> {
  if (findings.some((finding) => finding.confidence === "high")) {
    console.error(`${c.red}MCP pin refused. Review the high-confidence findings.${c.reset}`);
    return false;
  }
  const instructionsHash =
    instructions === undefined ? existing?.instructionsHash : hashInstructions(instructions);
  try {
    await saveMcpPin(root, result.server, existing, {
      hash: result.toolsetHash,
      toolCount: result.toolCount,
      pinnedAt: new Date().toISOString(),
      ...(instructionsHash !== undefined && { instructionsHash }),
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
    (arg, index) => !arg.startsWith("--") && !fileFlags.has(args[index - 1]),
  );
  const file = flagValue(args, "--tools");
  const init = flagValue(args, "--init");
  const initRequested = hasFlag(args, "--init") || init !== undefined;
  if (!server || !inputPath(file) || (initRequested && !inputPath(init))) {
    console.error(`${c.red}${USAGE}${c.reset}`);
    return false;
  }
  const root = process.cwd();
  const manifest = collectInputs(root, file, init);
  if (manifest.issues.length > 0) {
    showFindings([...mcpToolFindings(manifest.tools), ...manifest.instructionFindings]);
    return refuseCoverage(manifest.issues);
  }
  if (manifest.tools.length === 0) {
    showFindings(manifest.instructionFindings);
    console.error(`${c.red}The complete manifest contains no tool definitions.${c.reset}`);
    return false;
  }
  let existing: McpPin | undefined;
  try {
    existing = readMcpPin(root, server);
  } catch {
    showFindings([...mcpToolFindings(manifest.tools), ...manifest.instructionFindings]);
    console.error(
      `${c.red}MCP pin is unverified. The existing pin file could not be read safely.${c.reset}`,
    );
    return false;
  }
  const result = triageMcpTools(server, manifest.tools, existing?.hash);
  const findings = [...result.findings, ...manifest.instructionFindings];
  const drift = classifyInstructionsDrift(existing, manifest.instructions);
  showResult(result, findings, drift);
  if (hasFlag(args, "--pin"))
    return acceptPin(root, result, existing, findings, manifest.instructions);
  const passed =
    result.passed &&
    drift !== "changed" &&
    !findings.some((finding) => finding.confidence === "high");
  if (!passed)
    console.error(`${c.red}✗ MCP triage failed. Review the findings and pin status.${c.reset}`);
  return passed;
}
