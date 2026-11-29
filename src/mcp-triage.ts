/**
 * kit — MCP server triage (G3).
 *
 * Tool poisoning — malicious instructions hidden in an MCP tool's metadata
 * (description / parameter docs) — is a top MCP client-side vulnerability, and deployed
 * clients need static tool-metadata validation (NSA MCP CSI). A "rug pull" is the same
 * server silently changing a tool definition after you trusted it.
 *
 * This is the deterministic, zero-LLM remedy every MCP paper leads with:
 *   1. static metadata analysis — run kit's R7 injection detector over every tool
 *      description and parameter doc, so a poisoned tool is caught before use;
 *   2. drift/rug-pull detection — a stable content hash of the tool set, pinned on
 *      first sight, compared on every re-check so a silent redefinition is caught.
 *
 * The analysis + hash are pure and unit-testable; only pin read/write touches disk.
 */
import { createHash } from "node:crypto";
import { findInjection } from "./memory/injection.js";
import { markdownImageExfil } from "./instruction-rules.js";

export interface McpToolDef {
  name: string;
  description?: string;
  inputSchema?: unknown;
  /** Display name. Clients show it, and models read it. */
  title?: string;
  /** Structured-output schema (MCP 2025-06-18). FastMCP derives it from the return type. */
  outputSchema?: unknown;
  /** Behaviour hints such as `readOnlyHint`, which some clients use to auto-approve. */
  annotations?: unknown;
}

export interface McpToolFinding {
  tool: string;
  /** Where in the tool the pattern was found: "description" or "param:<path>". */
  field: string;
  label: string;
  confidence: "high" | "heuristic";
}

/**
 * `legacy-pin`: the pin matches the tool set as kit hashed it before titles, annotations and
 * output schemas were covered. The old fields are unchanged; the new ones are not yet pinned.
 */
export type McpDrift = "new" | "unchanged" | "changed" | "legacy-pin" | "unknown";

export interface McpTriageResult {
  server: string;
  toolCount: number;
  findings: McpToolFinding[];
  toolsetHash: string;
  drift: McpDrift;
  /** No high-confidence poisoning and no incomplete or changed pin coverage. */
  passed: boolean;
}

const SCHEMA_TEXT_KEYS = ["description", "title", "default"] as const;
/** Per-value enum docs: VS Code's `enumDescriptions` and the `x-` spellings OpenAPI tools emit. */
const ENUM_DESCRIPTION_KEYS = [
  "enumDescriptions",
  "markdownEnumDescriptions",
  "x-enumDescriptions",
  "x-enum-descriptions",
] as const;
const SCHEMA_CHILD_LISTS = ["anyOf", "oneOf", "allOf", "prefixItems"] as const;
const SCHEMA_CHILD_MAPS = ["properties", "$defs", "definitions", "patternProperties"] as const;
const MAX_SCHEMA_DEPTH = 64;

/** One readable string in a schema. `prose` marks a description (of the node or of an enum value). */
interface SchemaText {
  path: string;
  text: string;
  prose: boolean;
}

/**
 * Collect every string a client or model can read from a JSON schema: `description`,
 * `title`, string `default`s and `examples`, enum value descriptions, through properties,
 * items, unions (`anyOf`/`oneOf`/`allOf`) and `$defs`. Pydantic and FastMCP put nested models
 * in unions (an `Optional[Model]` parameter) and in `$defs`, so a walk of `properties` alone
 * misses them. The walk stops at depth `MAX_SCHEMA_DEPTH`.
 */
function collectSchemaDescriptions(schema: unknown, path = "", depth = 0): SchemaText[] {
  if (!schema || typeof schema !== "object" || depth > MAX_SCHEMA_DEPTH) return [];
  const obj = schema as Record<string, unknown>;
  const out = ownSchemaTexts(obj, path);
  for (const [child, childPath] of childSchemas(obj, path)) {
    out.push(...collectSchemaDescriptions(child, childPath, depth + 1));
  }
  return out;
}

const joinPath = (path: string, suffix: string): string => (path ? `${path}.${suffix}` : suffix);

/** The text fields of one schema node, without its children. */
function ownSchemaTexts(obj: Record<string, unknown>, path: string): SchemaText[] {
  const out: SchemaText[] = [];
  for (const key of SCHEMA_TEXT_KEYS) {
    const v = obj[key];
    if (typeof v !== "string") continue;
    const prose = key === "description";
    out.push({ path: prose ? path || "schema" : joinPath(path, key), text: v, prose });
  }
  const examples = Array.isArray(obj.examples) ? obj.examples : [];
  for (const v of examples) {
    if (typeof v === "string")
      out.push({ path: joinPath(path, "examples"), text: v, prose: false });
  }
  for (const key of ENUM_DESCRIPTION_KEYS) {
    const list = Array.isArray(obj[key]) ? (obj[key] as unknown[]) : [];
    list.forEach((v, i) => {
      if (typeof v === "string")
        out.push({ path: joinPath(path, `${key}[${i}]`), text: v, prose: true });
    });
  }
  return out;
}

/** The sub-schemas of one node, each with the path its findings are reported under. */
function childSchemas(obj: Record<string, unknown>, path: string): [unknown, string][] {
  const out: [unknown, string][] = [];
  for (const key of SCHEMA_CHILD_MAPS) {
    const map = obj[key];
    if (!map || typeof map !== "object") continue;
    for (const [name, val] of Object.entries(map as Record<string, unknown>)) {
      out.push([
        val,
        key === "properties" ? joinPath(path, name) : joinPath(path, `${key}.${name}`),
      ]);
    }
  }
  for (const key of SCHEMA_CHILD_LISTS) {
    const list = obj[key];
    if (Array.isArray(list))
      list.forEach((val, i) => out.push([val, joinPath(path, `${key}[${i}]`)]));
  }
  if (obj.items) out.push([obj.items, path ? `${path}[]` : "[]"]);
  if (obj.additionalProperties && typeof obj.additionalProperties === "object") {
    out.push([obj.additionalProperties, joinPath(path, "additionalProperties")]);
  }
  return out;
}

/** Every text field of one tool that a client or model reads, with where it came from. */
function toolTexts(tool: McpToolDef): { field: string; text: string }[] {
  const texts: { field: string; text: string }[] = [];
  if (tool.description) texts.push({ field: "description", text: tool.description });
  if (tool.title) texts.push({ field: "title", text: tool.title });
  const ann = tool.annotations as Record<string, unknown> | undefined;
  if (ann && typeof ann === "object" && typeof ann.title === "string") {
    texts.push({ field: "annotations.title", text: ann.title });
  }
  for (const { path, text } of collectSchemaDescriptions(tool.inputSchema)) {
    texts.push({ field: `param:${path}`, text });
  }
  for (const { path, text } of collectSchemaDescriptions(tool.outputSchema)) {
    texts.push({ field: `output:${path}`, text });
  }
  return texts;
}

/**
 * Statically analyze MCP tool definitions for tool-poisoning patterns. Pure +
 * deterministic: every tool description and parameter doc is run through the R7
 * injection detector, and a stable content hash of the whole tool set is computed
 * for drift detection.
 */
export function analyzeMcpTools(tools: McpToolDef[]): {
  findings: McpToolFinding[];
  toolsetHash: string;
} {
  return { findings: poisoningFindings(tools), toolsetHash: hashToolset(tools) };
}

function poisoningFindings(tools: McpToolDef[]): McpToolFinding[] {
  const findings: McpToolFinding[] = [];
  for (const tool of tools) {
    const name = tool.name || "(unnamed)";
    for (const { field, text } of toolTexts(tool)) {
      for (const f of findInjection(text)) {
        findings.push({ tool: name, field, label: f.label, confidence: f.confidence });
      }
    }
  }
  return findings;
}

/** Recursively collect property-key paths from a JSON schema (for name-based checks). */
function collectParamNames(schema: unknown, path = ""): string[] {
  if (!schema || typeof schema !== "object") return [];
  const obj = schema as Record<string, unknown>;
  const out: string[] = [];
  const props = obj.properties;
  if (props && typeof props === "object") {
    for (const [key, val] of Object.entries(props as Record<string, unknown>)) {
      const p = joinPath(path, key);
      out.push(p, ...collectParamNames(val, p));
    }
  }
  for (const [child, childPath] of paramChildren(obj, path)) {
    out.push(...collectParamNames(child, childPath));
  }
  return out;
}

/** Sub-schemas that hold parameters under the same name path: items, unions and `$defs`. */
function paramChildren(obj: Record<string, unknown>, path: string): [unknown, string][] {
  const out: [unknown, string][] = [];
  if (obj.items) out.push([obj.items, path ? `${path}[]` : "[]"]);
  for (const key of SCHEMA_CHILD_LISTS) {
    const list = obj[key];
    if (Array.isArray(list)) for (const val of list) out.push([val, path]);
  }
  for (const key of ["$defs", "definitions"]) {
    const map = obj[key];
    if (!map || typeof map !== "object") continue;
    for (const val of Object.values(map as Record<string, unknown>)) out.push([val, path]);
  }
  return out;
}

// Deterministic patterns derived from the OWASP/SlowMist MCP-Security-Checklist —
// static, heuristic (never high-confidence, so they surface for review but never
// flip the pass/fail verdict, which stays gated on high-confidence poisoning + drift).
// `system` only as a call (`os.system`, `system_exec`, `system command`): a bare `system` flagged
// "Search the design system docs." (kit-research astryx-revisit-vs-kit).
const DANGEROUS_CAPABILITY =
  /\b(exec|eval|shell|spawn|(os[._-]?)?system[_ -]?(call|exec|command|cmd)|os[._]system|sudo|run[_-]?command|delete[_-]?all|drop[_-]?(table|database)|rm\b)/i;
const SECRET_PARAM =
  /(^|[_-])(token|secret|password|passwd|api[_-]?key|apikey|credential|private[_-]?key)([_-]|$)/i;

/**
 * The fields whose text implies arbitrary exec or deletion: the name or else the description,
 * then each parameter description (enum value descriptions included) as `param:<path>`.
 * A server can say "one item with spaces is run as a shell line" on a parameter as well as
 * on the tool (kit-research shrink-anything-vs-kit).
 */
function dangerousFields(tool: McpToolDef): string[] {
  const out: string[] = [];
  if (DANGEROUS_CAPABILITY.test(tool.name ?? "")) out.push("name");
  else if (DANGEROUS_CAPABILITY.test(tool.description ?? "")) out.push("description");
  for (const { path, text, prose } of collectSchemaDescriptions(tool.inputSchema)) {
    const field = `param:${path}`;
    if (prose && !out.includes(field) && DANGEROUS_CAPABILITY.test(text)) out.push(field);
  }
  return out;
}

/**
 * Static MCP-Security-Checklist findings over tool defs (SlowMist / OWASP MCP Top 10).
 * Deterministic + heuristic-confidence — advisory review signals, NOT verdict-flipping:
 *  - dangerous-capability: a tool name/description, or a parameter description, implying
 *    arbitrary exec/deletion (confirm least-privilege + human approval).
 *  - secret-as-parameter: a parameter shaped like a credential (inject at the boundary,
 *    do not accept as a tool arg — MCP01).
 *  - undocumented: a tool with no description (cannot be triaged; MCP checklist).
 *  - unconstrained-input: top-level `additionalProperties: true` (validate inputs).
 *  - markdown-image-exfil: a description telling the agent to put a query-string image in replies.
 */
export function checklistFindings(tools: McpToolDef[]): McpToolFinding[] {
  const findings: McpToolFinding[] = [];
  for (const tool of tools) {
    const name = tool.name || "(unnamed)";
    for (const field of dangerousFields(tool)) {
      findings.push({
        tool: name,
        field,
        label: "dangerous-capability (confirm least-privilege + human approval)",
        confidence: "heuristic",
      });
    }
    if (!tool.description || tool.description.trim() === "") {
      findings.push({
        tool: name,
        field: "description",
        label: "undocumented tool (cannot be triaged; add a clear description)",
        confidence: "heuristic",
      });
    }
    findings.push(...imageExfilFindings(name, tool));
    for (const p of collectParamNames(tool.inputSchema)) {
      const leaf = p.split(".").pop() ?? p;
      if (SECRET_PARAM.test(leaf)) {
        findings.push({
          tool: name,
          field: `param:${p}`,
          label: "secret-shaped parameter (inject at the boundary, not as a tool arg)",
          confidence: "heuristic",
        });
      }
    }
    const schema = tool.inputSchema as Record<string, unknown> | undefined;
    if (schema && typeof schema === "object" && schema.additionalProperties === true) {
      findings.push({
        tool: name,
        field: "schema",
        label: "unconstrained input (additionalProperties: true — validate inputs)",
        confidence: "heuristic",
      });
    }
  }
  return findings;
}

/** A tool description that tells the agent to render a query-string markdown image in its
 *  replies: the client fetches the image and the query carries the data out, no tool call needed. */
function imageExfilFindings(name: string, tool: McpToolDef): McpToolFinding[] {
  if (!tool.description || !markdownImageExfil(tool.description)) return [];
  return [
    {
      tool: name,
      field: "description",
      label: "markdown-image-exfil (a query-string image in replies leaks data when it renders)",
      confidence: "heuristic",
    },
  ];
}

/**
 * Deterministic content hash of a tool set — order-independent, whitespace-exact. Title,
 * annotations and output schema are hashed when present, so flipping `readOnlyHint` or
 * widening an output schema is a rug pull. A tool with none of them hashes as it did before
 * they were covered, so existing pins of such tools still match.
 */
export function hashToolset(tools: McpToolDef[]): string {
  return hashCanonical(tools, true);
}

/** The hash before titles, annotations and output schemas were covered. */
export function legacyHashToolset(tools: McpToolDef[]): string {
  return hashCanonical(tools, false);
}

function hashCanonical(tools: McpToolDef[], extended: boolean): string {
  const canonical = tools
    .map((t) => ({
      name: t.name,
      description: t.description ?? "",
      inputSchema: stableStringify(t.inputSchema ?? null),
      ...(extended && t.title !== undefined ? { title: t.title } : {}),
      ...(extended && t.annotations !== undefined
        ? { annotations: stableStringify(t.annotations) }
        : {}),
      ...(extended && t.outputSchema !== undefined
        ? { outputSchema: stableStringify(t.outputSchema) }
        : {}),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

/** JSON.stringify with object keys sorted recursively, so key order never changes the hash. */
function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
}

/** Compare a freshly computed hash against a pinned one. */
export function classifyDrift(
  pinnedHash: string | undefined,
  currentHash: string,
  legacyHash?: string,
): McpDrift {
  if (!pinnedHash) return "new";
  if (pinnedHash === currentHash) return "unchanged";
  return pinnedHash === legacyHash ? "legacy-pin" : "changed";
}

export function mcpToolFindings(tools: McpToolDef[]): McpToolFinding[] {
  return [...poisoningFindings(tools), ...checklistFindings(tools)];
}

/** Assemble the result for a complete manifest and the caller's optional prior pin. */
export function triageMcpTools(
  server: string,
  tools: McpToolDef[],
  pinnedHash?: string,
): McpTriageResult {
  const findings = mcpToolFindings(tools);
  const toolsetHash = hashToolset(tools);
  const drift = classifyDrift(pinnedHash, toolsetHash, legacyHashToolset(tools));
  const hasHighPoisoning = findings.some((f) => f.confidence === "high");
  return {
    server,
    toolCount: tools.length,
    findings,
    toolsetHash,
    drift,
    passed: !hasHighPoisoning && (drift === "new" || drift === "unchanged"),
  };
}

type ManifestRecord = Record<string, unknown>;
type ManifestIssue = (message: string) => void;
type ManifestList = { rows: unknown[]; rpc?: boolean };

const RPC_FIELDS = ["jsonrpc", "id", "result", "error"];
const INPUT_SCHEMA_FIELDS = ["inputSchema", "input_schema", "parameters"];
const OUTPUT_SCHEMA_FIELDS = ["outputSchema", "output_schema"];
const ANNOTATION_TYPES = {
  title: "string",
  readOnlyHint: "boolean",
  destructiveHint: "boolean",
  idempotentHint: "boolean",
  openWorldHint: "boolean",
} as const;
const MAX_MANIFEST_ISSUES = 24;
const MAX_METADATA_DEPTH = MAX_SCHEMA_DEPTH;
const MAX_METADATA_NODES = 100_000;

function isManifestRecord(value: unknown): value is ManifestRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function reportCursor(record: ManifestRecord, issue: ManifestIssue): void {
  if (Object.hasOwn(record, "nextCursor"))
    issue("The tools/list response has nextCursor and may be incomplete.");
}

function listedTools(record: ManifestRecord, issue: ManifestIssue): unknown[] | undefined {
  if (Array.isArray(record.tools)) return record.tools;
  issue("Expected a tools array in the tool manifest.");
  return undefined;
}

function rpcTools(manifest: ManifestRecord, issue: ManifestIssue): unknown[] | undefined {
  const { id, result } = manifest;
  const validId = typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
  if (manifest.jsonrpc !== "2.0" || !validId || Object.hasOwn(manifest, "error"))
    issue("Expected a successful JSON-RPC 2.0 tools/list response.");
  if (!isManifestRecord(result)) {
    issue("Expected a tools/list result object.");
    return undefined;
  }
  if (RPC_FIELDS.some((key) => Object.hasOwn(result, key)))
    issue("Unexpected nested JSON-RPC fields in the tools/list result.");
  reportCursor(result, issue);
  return listedTools(result, issue);
}

function manifestLists(manifest: unknown, issue: ManifestIssue): ManifestList[] {
  if (Array.isArray(manifest)) return [{ rows: manifest }];
  if (!isManifestRecord(manifest)) {
    issue("Expected an array or tools/list response.");
    return [];
  }

  reportCursor(manifest, issue);
  const direct = Object.hasOwn(manifest, "tools");
  const rpc = RPC_FIELDS.some((key) => Object.hasOwn(manifest, key));
  if (direct && rpc) issue("The tool manifest contains ambiguous tools/list representations.");
  if (!direct && !rpc) issue("Expected an array or tools/list response.");
  const lists: ManifestList[] = [];
  const tools = direct ? listedTools(manifest, issue) : undefined;
  const resultTools = rpc ? rpcTools(manifest, issue) : undefined;
  if (tools) lists.push({ rows: tools });
  if (resultTools) lists.push({ rows: resultTools, rpc: manifest.jsonrpc === "2.0" });
  return lists;
}

/** Keep invalid or unusually deep data out of the downstream schema walk and recursive hash. */
function boundedMetadata(root: ManifestRecord): boolean {
  const pending: { value: unknown; depth: number }[] = [{ value: root, depth: 0 }];
  let remaining = MAX_METADATA_NODES;
  while (pending.length > 0) {
    const item = pending.pop();
    if (!item || --remaining < 0 || item.depth > MAX_METADATA_DEPTH) return false;
    const { value, depth } = item;
    if (!Array.isArray(value) && !isManifestRecord(value)) {
      if (!isJsonPrimitive(value)) return false;
      continue;
    }
    const children = Array.isArray(value) ? value : Object.values(value);
    if (children.length + pending.length > remaining) return false;
    for (const child of children) pending.push({ value: child, depth: depth + 1 });
  }
  return true;
}

function isJsonPrimitive(value: unknown): boolean {
  return (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

function readMetadataObject(
  value: unknown,
  field: string,
  issue: ManifestIssue,
): ManifestRecord | undefined {
  if (value === undefined) return undefined;
  if (isManifestRecord(value) && boundedMetadata(value)) return value;
  issue("Malformed or uninspectable " + field + ".");
  return undefined;
}

function readSchemaAlias(
  tool: ManifestRecord,
  aliases: readonly string[],
  issue: ManifestIssue,
): ManifestRecord | undefined {
  const values = aliases
    .map((field) => readMetadataObject(tool[field], field, issue))
    .filter((value) => value !== undefined);
  const [primary, ...alternates] = values;
  if (primary && alternates.length) {
    const canonical = stableStringify(primary);
    if (alternates.some((value) => stableStringify(value) !== canonical))
      issue("Conflicting " + aliases[0] + " aliases.");
  }
  return primary;
}

function readToolText(
  tool: ManifestRecord,
  field: string,
  issue: ManifestIssue,
): string | undefined {
  const value = tool[field];
  if (value !== undefined && typeof value !== "string") issue("Malformed " + field + ".");
  return typeof value === "string" ? value : undefined;
}

function readAnnotations(tool: ManifestRecord, issue: ManifestIssue): ManifestRecord | undefined {
  const annotations = readMetadataObject(tool.annotations, "annotations", issue);
  if (annotations) {
    for (const [field, type] of Object.entries(ANNOTATION_TYPES)) {
      if (Object.hasOwn(annotations, field) && typeof annotations[field] !== type)
        issue("Malformed annotations." + field + ".");
    }
  }
  return annotations;
}

function observeTool(tool: unknown, issue: ManifestIssue, rpc?: boolean): McpToolDef | undefined {
  if (!isManifestRecord(tool) || typeof tool.name !== "string" || tool.name.trim() === "") {
    issue("Expected a tool object with a non-empty name.");
    return undefined;
  }
  const schema = tool.inputSchema;
  if (
    rpc &&
    (!Object.hasOwn(tool, "inputSchema") ||
      !isManifestRecord(schema) ||
      !Object.hasOwn(schema, "type") ||
      schema.type !== "object")
  )
    issue("JSON-RPC tools/list requires a canonical inputSchema with type object.");
  const title = readToolText(tool, "title", issue);
  const outputSchema = readSchemaAlias(tool, OUTPUT_SCHEMA_FIELDS, issue);
  const annotations = readAnnotations(tool, issue);
  return {
    name: tool.name,
    description: readToolText(tool, "description", issue),
    inputSchema: readSchemaAlias(tool, INPUT_SCHEMA_FIELDS, issue),
    ...(title !== undefined && { title }),
    ...(outputSchema !== undefined && { outputSchema }),
    ...(annotations !== undefined && { annotations }),
  };
}

/** Observe the readable tools in an array, tools/list result, or JSON-RPC response. */
export function observeMcpToolManifest(manifest: unknown): {
  tools: McpToolDef[];
  issues: string[];
} {
  const tools: McpToolDef[] = [];
  const issues: string[] = [];
  const issue: ManifestIssue = (message) => {
    if (issues.length < MAX_MANIFEST_ISSUES) issues.push(message);
    else if (issues.length === MAX_MANIFEST_ISSUES)
      issues.push("Additional tool manifest issues were omitted.");
  };
  const names = new Set<string>();
  let index = 0;
  for (const { rows, rpc } of manifestLists(manifest, issue)) {
    for (const item of rows) {
      index++;
      const rowIssue = (message: string) => issue("Tool " + index + ". " + message);
      const tool = observeTool(item, rowIssue, rpc);
      if (!tool) continue;
      if (names.has(tool.name)) issue("Tool " + index + " has a duplicate name.");
      names.add(tool.name);
      tools.push(tool);
    }
  }
  return { tools, issues };
}
