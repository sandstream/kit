/**
 * `kit triage mcp <server> --tools <manifest.json> [--init <initialize.json>] [--pin]`: static MCP
 * metadata triage (G3). Reads a tools/list manifest, the server's `initialize` result and its
 * prompts, resources, resource templates and MCP skills (keys beside `tools`), runs kit's
 * injection detector over their text (tool poisoning), and compares content hashes against a pin
 * (rug-pull / drift). Exits non-zero on high-confidence poisoning or a silent change. `--pin`
 * records the pin. Deterministic, zero-LLM.
 */
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag, flagValue } from "../utils/flags.js";
import { triageMcpTools, extractToolDefs, type McpTriageResult } from "../mcp-triage.js";
import {
  classifyInstructionsDrift,
  extractServerInstructions,
  hashInstructions,
  instructionsFindings,
  type InstructionsDrift,
} from "../mcp-instructions.js";
import {
  MCP_LISTS,
  classifyListDrift,
  extractLists,
  listFindings,
  pinListHashes,
  type ListDrift,
  type ListsPin,
  type McpListName,
  type McpLists,
} from "../mcp-lists.js";
import {
  diffSkillManifests,
  skillManifests,
  unpinnableSkills,
  type SkillFileChange,
  type SkillManifests,
} from "../mcp-skill-files.js";

const MCP_PIN_FILE = ".kit-mcp-pins.json";

interface McpPin extends ListsPin {
  hash: string;
  toolCount: number;
  pinnedAt: string;
  /** sha256 of the `initialize` result's `instructions`; absent in older pins. */
  instructionsHash?: string;
  /** Each MCP skill's file manifest (path → digest and size); absent in older pins. */
  skillFiles?: SkillManifests;
}

interface McpInputs {
  tools: ReturnType<typeof extractToolDefs>;
  /** undefined: neither file carried an `initialize` result. */
  instructions: string | undefined;
  /** The prompts, resources, templates and skills that were read. */
  lists: McpLists;
}

const USAGE = "usage: kit triage mcp <server> --tools <manifest.json> [--init <init.json>] [--pin]";

async function readJson(path: string): Promise<unknown> {
  return JSON.parse(await readFile(resolve(process.cwd(), path), "utf-8"));
}

/** Read the manifest, the optional `initialize` result and the lists. Prints and returns null on error. */
async function readInputs(toolsPath: string, args: string[]): Promise<McpInputs | null> {
  const initPath = flagValue(args, "--init");
  try {
    const manifest = await readJson(toolsPath);
    const init = initPath ? await readJson(initPath) : manifest;
    const tools = extractToolDefs(manifest);
    if (tools.length > 0) {
      // `prompts`, `resources`, `resourceTemplates` and `skills` keys beside `tools`.
      return {
        tools,
        instructions: extractServerInstructions(init),
        lists: extractLists(manifest),
      };
    }
    console.error(`${c.red}no tool definitions found in ${toolsPath}${c.reset}`);
  } catch (err) {
    console.error(
      `${c.red}could not read MCP input: ${err instanceof Error ? err.message : err}${c.reset}`,
    );
  }
  return null;
}

const TOOL_DRIFT: Record<string, string> = {
  new: `${c.dim}new server — no prior pin${c.reset}`,
  unchanged: `${c.green}✓ tool set unchanged since pin${c.reset}`,
  changed: `${c.red}✗ RUG-PULL: tool set changed since pin${c.reset}`,
  "legacy-pin": `${c.yellow}! pin predates title, annotation and output-schema coverage — review them, then re-pin with --pin${c.reset}`,
  unknown: `${c.dim}drift unknown${c.reset}`,
};

const INSTRUCTIONS_DRIFT: Record<InstructionsDrift, string> = {
  new: `${c.dim}server instructions: no prior pin${c.reset}`,
  unchanged: `${c.green}✓ server instructions unchanged since pin${c.reset}`,
  changed: `${c.red}✗ RUG-PULL: server instructions changed since pin${c.reset}`,
  "not-pinned": `${c.yellow}! server instructions not pinned yet — review them, then re-pin with --pin${c.reset}`,
  "not-read": `${c.yellow}! server instructions not read — pass the initialize result with --init <file>${c.reset}`,
};

/** The report line for one list's drift. */
function listDriftLine(name: McpListName, drift: ListDrift, count: number | undefined): string {
  switch (drift) {
    case "new":
      return `${c.dim}${name}: no prior pin (${count})${c.reset}`;
    case "unchanged":
      return `${c.green}✓ ${name} unchanged since pin (${count})${c.reset}`;
    case "changed":
      return `${c.red}✗ RUG-PULL: ${name} changed since pin${c.reset}`;
    case "not-pinned":
      return `${c.yellow}! ${name} not pinned yet — review them, then re-pin with --pin${c.reset}`;
    default:
      return `${c.yellow}! ${name} not read — add the ${name} list as a "${name}" key in the --tools file${c.reset}`;
  }
}

function printReport(
  server: string,
  result: McpTriageResult,
  findings: McpTriageResult["findings"],
  drift: InstructionsDrift,
  lists: { name: McpListName; drift: ListDrift; count: number | undefined }[],
): void {
  console.log(`${c.bold}MCP triage: ${server}${c.reset} (${result.toolCount} tools)`);
  if (findings.length === 0) console.log(`  ${c.green}✓ no tool-poisoning patterns${c.reset}`);
  for (const f of findings) {
    const tag =
      f.confidence === "high" ? `${c.red}[HIGH]${c.reset}` : `${c.yellow}[heur]${c.reset}`;
    console.log(`  ${tag} ${f.tool} · ${f.field}: ${f.label}`);
  }
  console.log(`  ${TOOL_DRIFT[result.drift]}`);
  console.log(`  ${INSTRUCTIONS_DRIFT[drift]}`);
  for (const l of lists) console.log(`  ${listDriftLine(l.name, l.drift, l.count)}`);
  console.log(`  ${c.dim}hash ${result.toolsetHash.slice(0, 16)}…${c.reset}`);
}

function skillChangeLine(ch: SkillFileChange): string {
  const what = ch.file ? `${ch.file} ${ch.change}` : ch.change;
  const detail = ch.detail ? ` (${ch.detail})` : "";
  return `${c.red}✗ RUG-PULL: skill ${ch.skill}: ${what}${detail}${c.reset}`;
}

/**
 * Report each MCP skill's files against the pinned manifest, per file. Nothing is fetched: the
 * digests and sizes come from `skills/list`. Returns whether any skill or file changed.
 */
function reportSkillFiles(pin: McpPin | undefined, skills: unknown[] | undefined): boolean {
  if (!skills) return false;
  const now = skillManifests(skills);
  for (const u of unpinnableSkills(now)) {
    console.log(`  ${c.yellow}! skill ${u.skill}: ${u.why} — kit cannot pin its files${c.reset}`);
  }
  if (!pin) return false;
  if (!pin.skillFiles) {
    console.log(`  ${c.yellow}! skill file manifests not pinned yet — re-pin with --pin${c.reset}`);
    return false;
  }
  const changes = diffSkillManifests(pin.skillFiles, now);
  for (const ch of changes) console.log(`  ${skillChangeLine(ch)}`);
  if (changes.length === 0 && Object.keys(now).length > 0) {
    console.log(`  ${c.green}✓ skill files unchanged since pin${c.reset}`);
  }
  return changes.length > 0;
}

/** Record the pin. Text that was not read keeps the hash it was pinned with. */
async function writePin(
  pinPath: string,
  pins: Record<string, McpPin>,
  server: string,
  result: McpTriageResult,
  inputs: McpInputs,
): Promise<boolean> {
  const old = pins[server];
  const instructionsHash =
    inputs.instructions === undefined
      ? old?.instructionsHash
      : hashInstructions(inputs.instructions);
  const listHashes = pinListHashes(old, inputs.lists);
  const skills = inputs.lists.skills;
  const skillFiles = skills ? skillManifests(skills) : old?.skillFiles;
  pins[server] = {
    hash: result.toolsetHash,
    toolCount: result.toolCount,
    pinnedAt: new Date().toISOString(),
    ...(instructionsHash === undefined ? {} : { instructionsHash }),
    ...(Object.keys(listHashes).length === 0 ? {} : { listHashes }),
    ...(skillFiles === undefined ? {} : { skillFiles }),
  };
  try {
    await writeFile(pinPath, JSON.stringify(pins, null, 2) + "\n", "utf-8");
    console.log(`  ${c.green}✓ pinned${c.reset}`);
    return true;
  } catch (err) {
    console.error(
      `${c.red}could not write pin: ${err instanceof Error ? err.message : err}${c.reset}`,
    );
    return false;
  }
}

export async function cmdTriageMcp(args: string[]): Promise<boolean> {
  const server = args.find((a) => !a.startsWith("--"));
  const toolsPath = flagValue(args, "--tools");
  if (!server || !toolsPath) {
    console.error(`${c.red}${USAGE}${c.reset}`);
    console.error(
      `${c.dim}manifest = a tools/list response (or a JSON array of tool defs) for the server; init = its initialize result${c.reset}`,
    );
    return false;
  }
  const inputs = await readInputs(toolsPath, args);
  if (!inputs) return false;

  const pinPath = resolve(process.cwd(), MCP_PIN_FILE);
  const pins = await readMcpPins(pinPath);
  const result = triageMcpTools(server, inputs.tools, pins[server]?.hash);
  const findings = [
    ...result.findings,
    ...instructionsFindings(inputs.instructions),
    ...listFindings(inputs.lists),
  ];
  const drift = classifyInstructionsDrift(pins[server], inputs.instructions);
  const lists = MCP_LISTS.map((name) => ({
    name,
    drift: classifyListDrift(pins[server], name, inputs.lists[name]),
    count: inputs.lists[name]?.length,
  }));
  printReport(server, result, findings, drift, lists);
  const skillsChanged = reportSkillFiles(pins[server], inputs.lists.skills);
  const poisoned = findings.some((f) => f.confidence === "high");

  if (hasFlag(args, "--pin")) {
    // Pinning accepts the current state as trusted, so drift can't fail this run.
    return (await writePin(pinPath, pins, server, result, inputs)) && !poisoned;
  }
  const listChanged = lists.some((l) => l.drift === "changed");
  const passed =
    result.passed && !poisoned && drift !== "changed" && !listChanged && !skillsChanged;
  if (!passed) {
    console.error(`${c.red}✗ MCP triage failed (poisoning or rug-pull) — review above${c.reset}`);
  }
  return passed;
}

async function readMcpPins(pinPath: string): Promise<Record<string, McpPin>> {
  try {
    return JSON.parse(await readFile(pinPath, "utf-8")) as Record<string, McpPin>;
  } catch {
    return {};
  }
}
