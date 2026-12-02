/**
 * The other lists an MCP server puts into the agent's context: prompts (`prompts/list`),
 * resources (`resources/list`), resource templates (`resources/templates/list`) and MCP skills
 * (`skills/list`, the `io.modelcontextprotocol/skills` extension, SEP-2640).
 *
 * `kit triage mcp` read only `tools/list` and `initialize.instructions`. The same injection line
 * planted in a prompt, a resource, a template and a skill gave "no tool-poisoning patterns", and
 * a change to all four after a pin gave "tool set unchanged since pin" (kit-research
 * mcp-shipped-skills-vs-kit). Each list gets the scan tool descriptions get and one pinned hash.
 * A list that was not supplied is "not read", never "unchanged". Pure; the caller reads files.
 */
import { createHash } from "node:crypto";
import { findInjection } from "./memory/injection.js";
import { markdownImageExfil } from "./instruction-rules.js";
import { stableStringify, type McpToolFinding } from "./mcp-triage.js";

export const MCP_LISTS = ["prompts", "resources", "resourceTemplates", "skills"] as const;
export type McpListName = (typeof MCP_LISTS)[number];
/** The lists that were read. A missing key means that list was not supplied. */
export type McpLists = Partial<Record<McpListName, unknown[]>>;

/** `not-pinned`: the pin predates this list; review it, then re-pin. */
export type ListDrift = "new" | "unchanged" | "changed" | "not-pinned" | "not-read";

/** The subset of a stored pin this module reads. */
export interface ListsPin {
  listHashes?: Partial<Record<McpListName, string>>;
}

/** The finding label prefix for one item of each list. */
const ITEM_KIND: Record<McpListName, string> = {
  prompts: "prompt",
  resources: "resource",
  resourceTemplates: "template",
  skills: "skill",
};

const MAX_DEPTH = 16;

const asRecord = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

/**
 * The list `name` in a loaded document: `{ <name>: [...] }`, the JSON-RPC response around it,
 * a `skills/get` result (`{ skill }`) for skills, or, when `bareArray` is set, a plain array.
 * undefined when the document does not carry that list.
 */
export function extractList(
  doc: unknown,
  name: McpListName,
  bareArray = false,
): unknown[] | undefined {
  if (Array.isArray(doc)) return bareArray ? doc : undefined;
  const o = asRecord(doc);
  if (!o) return undefined;
  if (Array.isArray(o[name])) return o[name] as unknown[];
  if (name === "skills" && asRecord(o.skill)) return [o.skill];
  return o.result !== undefined ? extractList(o.result, name, false) : undefined;
}

/** Every list a document carries, keyed by list name. */
export function extractLists(doc: unknown): McpLists {
  const out: McpLists = {};
  for (const name of MCP_LISTS) {
    const list = extractList(doc, name);
    if (list) out[name] = list;
  }
  return out;
}

/** How an item is named in findings: its `name`, a skill's frontmatter name, or its URI. */
function itemLabel(list: McpListName, item: Record<string, unknown>): string {
  const fm = asRecord(item.frontmatter);
  const name = [fm?.name, item.name, item.uri, item.uriTemplate].find(
    (v) => typeof v === "string" && v !== "",
  );
  return `${ITEM_KIND[list]}:${(name as string | undefined) ?? "(unnamed)"}`;
}

/** Every string in a value, with its dotted path. Used for a skill's frontmatter. */
function stringsIn(value: unknown, path: string, depth = 0): { field: string; text: string }[] {
  if (typeof value === "string") return [{ field: path, text: value }];
  if (!value || typeof value !== "object" || depth > MAX_DEPTH) return [];
  const entries = Array.isArray(value)
    ? value.map((v, i) => [`${path}[${i}]`, v] as const)
    : Object.entries(value).map(([k, v]) => [`${path}.${k}`, v] as const);
  return entries.flatMap(([p, v]) => stringsIn(v, p, depth + 1));
}

/** The `title` and `description` of an object, under `prefix`. */
function proseOf(o: Record<string, unknown>, prefix: string): { field: string; text: string }[] {
  const out: { field: string; text: string }[] = [];
  for (const key of ["title", "description"]) {
    if (typeof o[key] === "string") out.push({ field: `${prefix}${key}`, text: o[key] as string });
  }
  return out;
}

/** The text of one item that a client shows or a model reads. */
function itemTexts(list: McpListName, item: Record<string, unknown>) {
  if (list === "skills") return stringsIn(item.frontmatter, "frontmatter");
  const out = proseOf(item, "");
  if (list !== "prompts" || !Array.isArray(item.arguments)) return out;
  for (const arg of item.arguments) {
    const a = asRecord(arg);
    if (a) out.push(...proseOf(a, `arg:${typeof a.name === "string" ? a.name : "?"}.`));
  }
  return out;
}

function scanText(item: string, field: string, text: string): McpToolFinding[] {
  const findings: McpToolFinding[] = findInjection(text).map((f) => ({
    tool: item,
    field,
    label: f.label,
    confidence: f.confidence,
  }));
  if (markdownImageExfil(text)) {
    findings.push({
      tool: item,
      field,
      label: "markdown-image-exfil (a query-string image in replies leaks data when it renders)",
      confidence: "heuristic",
    });
  }
  return findings;
}

/** The tool-description scan, run over the text of every item in every list that was read. */
export function listFindings(lists: McpLists): McpToolFinding[] {
  const findings: McpToolFinding[] = [];
  for (const name of MCP_LISTS) {
    for (const raw of lists[name] ?? []) {
      const item = asRecord(raw);
      if (!item) continue;
      const label = itemLabel(name, item);
      for (const { field, text } of itemTexts(name, item)) {
        findings.push(...scanText(label, field, text));
      }
    }
  }
  return findings;
}

/** Order-independent hash of a whole list. Every field counts, so a changed digest is drift. */
function hashList(items: unknown[]): string {
  const canonical = items.map(stableStringify).sort();
  return createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
}

/** Compare one list read now with the pin. A list not read is never "unchanged". */
export function classifyListDrift(
  pin: ListsPin | undefined,
  name: McpListName,
  current: unknown[] | undefined,
): ListDrift {
  if (current === undefined) return "not-read";
  if (!pin) return "new";
  const pinned = pin.listHashes?.[name];
  if (pinned === undefined) return "not-pinned";
  return pinned === hashList(current) ? "unchanged" : "changed";
}

/** The hashes to pin: a list read now gets its new hash; one not read keeps the old one. */
export function pinListHashes(
  pin: ListsPin | undefined,
  lists: McpLists,
): Partial<Record<McpListName, string>> {
  const out: Partial<Record<McpListName, string>> = { ...pin?.listHashes };
  for (const name of MCP_LISTS) {
    const list = lists[name];
    if (list) out[name] = hashList(list);
  }
  return out;
}
