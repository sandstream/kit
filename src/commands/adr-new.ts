/**
 * `kit adr new <title>` — scaffold the next numbered Architecture Decision Record under
 * `docs/adr/` (or existing `docs/decisions/`) with parseable frontmatter and a `kit-enforce`
 * starter template.
 */
import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { c } from "../utils/colors.js";
import { isReadOnlyMode, refuseWrite } from "../read-only-mode.js";

const NUMBERED_ADR_RE = /^(\d{4})-[^/\\]+\.md$/;

/** Next sequential ADR number in `adrDir` (1 when absent or empty). Pure over directory listing. */
export function nextAdrNumber(adrDir: string): number {
  if (!existsSync(adrDir)) return 1;
  let max = 0;
  for (const name of readdirSync(adrDir)) {
    const match = NUMBERED_ADR_RE.exec(name);
    if (!match) continue;
    const num = Number.parseInt(match[1]!, 10);
    if (num > max) max = num;
  }
  return max + 1;
}

/** Deterministic URL/filename slug for an ADR title. Pure. */
export function slugifyAdrTitle(title: string): string {
  const slug = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60)
    .replace(/-+$/g, "");
  return slug || "untitled";
}

function resolveAdrDir(cwd: string): string {
  const preferred = join(cwd, "docs", "adr");
  if (existsSync(preferred)) return preferred;
  const legacy = join(cwd, "docs", "decisions");
  if (existsSync(legacy)) return legacy;
  return preferred;
}

/** Render a new `proposed` ADR markdown document compatible with `parseAdr()`. Pure. */
export function renderAdrTemplate(id: string, title: string): string {
  const safeTitle = title.replace(/\r?\n/g, " ").trim();
  return [
    "---",
    `id: ${id}`,
    `title: ${safeTitle}`,
    "status: proposed",
    "---",
    "",
    `# ${id}: ${safeTitle}`,
    "",
    "## Decision",
    "",
    "Describe the architectural decision and its scope.",
    "",
    "## Rationale",
    "",
    "Document the constraints, alternatives considered, and evidence.",
    "",
    "## Consequences",
    "",
    "List trade-offs, migration steps, and how `kit adr check` enforces this decision.",
    "",
    "<!--",
    "To enforce automatically once status is changed to `accepted`, add a `kit-enforce` block",
    "or list test files under `enforced_by:` in the frontmatter.",
    "-->",
    "",
  ].join("\n");
}

/** Create the next numbered ADR file without overwriting existing files. */
export function createAdrFile(cwd: string, title: string): { id: string; filePath: string } {
  const cleanTitle = title.trim();
  if (!cleanTitle) throw new Error("ADR title is required");
  const adrDir = resolveAdrDir(cwd);
  mkdirSync(adrDir, { recursive: true });
  const num = nextAdrNumber(adrDir);
  const padded = String(num).padStart(4, "0");
  const id = `ADR-${padded}`;
  const slug = slugifyAdrTitle(cleanTitle);
  const filePath = join(adrDir, `${padded}-${slug}.md`);
  writeFileSync(filePath, renderAdrTemplate(id, cleanTitle), { encoding: "utf8", flag: "wx" });
  return { id, filePath };
}

/** CLI handler for `kit adr new <title>`. */
export async function adrNew(cwd: string, args: readonly string[]): Promise<boolean> {
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite("adr-new", {}, { cwd });
    console.error(refusal.reason);
    return false;
  }
  const title = args
    .filter((arg) => !arg.startsWith("-"))
    .join(" ")
    .trim();
  if (!title) {
    console.error("Usage: kit adr new <title>");
    return false;
  }
  const { id, filePath } = createAdrFile(cwd, title);
  console.log(`${c.green}✓${c.reset} Created ${id} at ${relative(cwd, filePath)}`);
  return true;
}
