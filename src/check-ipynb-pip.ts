/**
 * Detect unpinned `!pip install` / `%pip install` commands inside Jupyter notebooks (`.ipynb`).
 *
 * Notebooks often install Python packages inline in code cells (`!pip install requests`,
 * `%pip install -q numpy>=1.26`). Without an exact `==` pin, re-running the notebook pulls
 * arbitrary newer versions. Bounded to three directory levels to match IaC/manifest discovery.
 */
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

const MAX_DEPTH = 3;
const SKIPPED = new Set([
  "node_modules",
  ".git",
  ".venv",
  "venv",
  "dist",
  "build",
  "out",
  ".ipynb_checkpoints",
  "__pycache__",
  "coverage",
]);

const PIP_INSTALL_RE = /^\s*(?:!|%)(?:pip3?|python3?\s+-m\s+pip)\s+install\b(.*)$/;

const VALUE_FLAGS = new Set([
  "-r",
  "--requirement",
  "-c",
  "--constraint",
  "-e",
  "--editable",
  "-i",
  "--index-url",
  "--extra-index-url",
  "-f",
  "--find-links",
  "-t",
  "--target",
  "--platform",
  "--python-version",
  "--implementation",
  "--abi",
  "--root",
  "--prefix",
  "--src",
  "--cache-dir",
  "--timeout",
  "--retries",
  "--trusted-host",
]);

export interface UnpinnedNotebookPip {
  file: string;
  cell: number;
  spec: string;
}

export interface NotebookPipSummary {
  checked: string | null;
  unpinned: UnpinnedNotebookPip[];
}

function stripInlineComment(line: string): string {
  const idx = line.indexOf(" #");
  return idx >= 0 ? line.slice(0, idx) : line;
}

function stripQuotes(token: string): string {
  if (
    (token.startsWith('"') && token.endsWith('"')) ||
    (token.startsWith("'") && token.endsWith("'"))
  ) {
    return token.slice(1, -1);
  }
  return token;
}

function isPinnedSpec(spec: string): boolean {
  if (/^(?:https?:\/\/|git\+|file:|\/|\.\.?\/)/.test(spec)) return true;
  if (spec.includes("@")) return true;
  return /^[A-Za-z0-9._-]+(?:\[[^\]]+\])?==[^\s,;]+$/.test(spec);
}

/** Extract unpinned package specifiers from a single `!pip install` / `%pip install` line. */
function unpinnedSpecsFromLine(line: string): string[] {
  const m = PIP_INSTALL_RE.exec(stripInlineComment(line.trim()));
  if (!m) return [];
  const tokens = m[1].trim().split(/\s+/).filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const raw = tokens[i];
    if (raw === "&&" || raw === ";" || raw === "||") break;
    if (VALUE_FLAGS.has(raw)) {
      i++;
      continue;
    }
    if (raw.startsWith("-")) continue;
    const spec = stripQuotes(raw);
    if (spec && !isPinnedSpec(spec)) out.push(spec);
  }
  return out;
}

function cellLines(source: unknown): string[] {
  if (typeof source === "string") return source.split(/\r?\n/);
  if (Array.isArray(source)) return source.filter((s): s is string => typeof s === "string");
  return [];
}

/** Parse one `.ipynb` JSON document and return every unpinned `!pip` / `%pip` install specifier. */
export function findUnpinnedNotebookPipInContent(
  content: string,
  file: string,
): UnpinnedNotebookPip[] {
  let doc: unknown;
  try {
    doc = JSON.parse(content);
  } catch {
    return [];
  }
  if (!doc || typeof doc !== "object") return [];
  const cells = (doc as { cells?: unknown }).cells;
  if (!Array.isArray(cells)) return [];
  const out: UnpinnedNotebookPip[] = [];
  for (let idx = 0; idx < cells.length; idx++) {
    const cell = cells[idx] as { cell_type?: unknown; source?: unknown } | null;
    if (!cell || cell.cell_type !== "code") continue;
    for (const line of cellLines(cell.source)) {
      for (const spec of unpinnedSpecsFromLine(line)) {
        out.push({ file, cell: idx + 1, spec });
      }
    }
  }
  return out;
}

async function listNotebooks(root: string): Promise<string[]> {
  const found: string[] = [];
  const walk = async (dir: string, rel: string, depth: number): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isFile() && entry.name.endsWith(".ipynb")) found.push(path);
      if (entry.isDirectory() && depth < MAX_DEPTH && !SKIPPED.has(entry.name)) {
        await walk(join(dir, entry.name), path, depth + 1);
      }
    }
  };
  await walk(root, "", 0);
  return found.sort();
}

/** Scan bounded `.ipynb` notebooks under `root` for unpinned inline `!pip` / `%pip` installs. */
export async function checkNotebookPipPins(root: string): Promise<NotebookPipSummary> {
  const notebooks = await listNotebooks(root);
  if (notebooks.length === 0) return { checked: null, unpinned: [] };
  const unpinned: UnpinnedNotebookPip[] = [];
  for (const rel of notebooks) {
    const raw = await readFile(join(root, rel), "utf-8").catch(() => undefined);
    if (raw === undefined) continue;
    unpinned.push(...findUnpinnedNotebookPipInContent(raw, rel));
  }
  const label = notebooks.length === 1 ? notebooks[0] : `${notebooks.length} .ipynb notebooks`;
  return { checked: label, unpinned };
}
