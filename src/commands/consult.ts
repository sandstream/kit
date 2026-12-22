/**
 * `kit consult <path>` and `kit consult --area <key>` (ADR-0014 step 3): the area that owns a file,
 * its owner, its source files, the ADRs that bind it and the open items that name its files.
 *
 * Read-only and without a model (ADR-0001, ADR-0007): it reads `contracts/areas.json`, the ADRs,
 * the source tree and the ledger, and opens the ledger read-only. The `kit_consult` MCP tool calls
 * `gatherConsultation`, so the CLI and the tool cannot disagree.
 */
import { existsSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag, flagValue } from "../utils/flags.js";
import { listAreaSourceFiles, parseAreas } from "../areas.js";
import {
  consult,
  framedConsultation,
  type Consultation,
  type ConsultItem,
  type ConsultQuery,
} from "../areas-consult.js";
import { sanitizeDisplayText } from "../display-text.js";
import { loadAdrs } from "./adr.js";
import { getMemoryDbPath, openMemoryDbReadOnly } from "../memory/db.js";
import { palList } from "../memory/pal.js";

/** The open ledger items of the project at `root`, or `undefined` when the ledger cannot be read. */
function readOpenItems(root: string): ConsultItem[] | undefined {
  const path = getMemoryDbPath();
  if (!existsSync(path)) return undefined;
  let db: ReturnType<typeof openMemoryDbReadOnly> | undefined;
  try {
    db = openMemoryDbReadOnly(path);
    return palList(db, { status: "open", scope: root, readOnly: true }).map(
      ({ id, title, detail }) => ({ id, title, detail }),
    );
  } catch {
    return undefined;
  } finally {
    db?.close();
  }
}

/** A path as the area list writes it: relative to `root`, with `/`. */
export function areaPath(root: string, path: string): string {
  return relative(root, resolve(root, path)).split(sep).join("/");
}

/** Read the repository at `root` and answer `query`. Never writes. */
export function gatherConsultation(
  root: string,
  query: ConsultQuery,
): Consultation | { error: string } {
  const areasFile = join(root, "contracts", "areas.json");
  if (!existsSync(areasFile)) return { error: "this repository has no contracts/areas.json" };
  const areas = parseAreas(JSON.parse(readFileSync(areasFile, "utf-8")));
  const files = listAreaSourceFiles(root);
  const path = query.path === undefined ? undefined : areaPath(root, query.path);
  return consult(
    { areas, adrs: loadAdrs(root), files, items: readOpenItems(resolve(root)) },
    { ...query, ...(path === undefined ? {} : { path }) },
  );
}

/** The answer for a person. Every repository string is made safe for a terminal first. */
function render(answer: Consultation): void {
  const t = sanitizeDisplayText;
  const { area } = answer;
  const where = answer.path ? `${t(answer.path)} is in ` : "";
  const name = `area ${area.id} ${t(area.key)}`;
  console.log(`${where}${c.bold}${name}${c.reset} (${t(area.name)}), owner: ${t(area.owner)}`);
  console.log(`  ${answer.files.length} source files`);
  console.log(`  ADRs:`);
  for (const adr of answer.adrs) {
    const label = `${t(adr.id)} ${t(adr.title)} [${t(adr.status)}, ${adr.via}]`;
    console.log(`    ${label} ${c.dim}${t(adr.file)}${c.reset}`);
  }
  if (answer.openItems === null) {
    console.log(`  Open items: ${c.dim}the ledger could not be read${c.reset}`);
    return;
  }
  console.log(`  Open items that name a file of this area: ${answer.openItems.length}`);
  for (const item of answer.openItems) console.log(`    ${t(item.id)} ${t(item.title)}`);
}

export async function cmdConsult(): Promise<boolean> {
  const args = process.argv.slice(3);
  const area = flagValue(process.argv, "--area");
  const path = args.find((arg, index) => !arg.startsWith("-") && args[index - 1] !== "--area");
  if (
    hasFlag(args, "--help") ||
    hasFlag(args, "-h") ||
    (area === undefined && path === undefined)
  ) {
    console.log(
      `${c.bold}kit consult${c.reset}: the area that owns a file, and what binds it (ADR-0014)\n`,
    );
    console.log("Usage:");
    console.log(
      "  kit consult <path>          The area of <path>, its owner, files, ADRs and open items",
    );
    console.log("  kit consult --area <key>    The same for an area key from contracts/areas.json");
    console.log("  kit consult <path> --json   Print the answer as JSON");
    return hasFlag(args, "--help") || hasFlag(args, "-h");
  }
  const answer = gatherConsultation(process.cwd(), area === undefined ? { path } : { area });
  if ("error" in answer) {
    console.error(`kit consult: ${sanitizeDisplayText(answer.error)}`);
    return false;
  }
  if (hasFlag(args, "--json")) console.log(JSON.stringify(framedConsultation(answer), null, 2));
  else render(answer);
  return true;
}
