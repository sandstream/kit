import { lstatSync, opendirSync, realpathSync, type BigIntStats } from "node:fs";
import { isAbsolute, join } from "node:path";

import type { GlobalPackage } from "./check-global-packages.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import type { ToolConfig } from "./config.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

export const MISE_KIT_NPM_TOOL_ORIGIN = "mise Kit npm tool";
const PREFIX = "npm:";
// These ASCII spellings have an unambiguous mapping within one npm name segment.
// The scoped and unscoped forms can still collapse to the same mise directory.
const PACKAGE = /^(?:@[a-z0-9]+(?:-[a-z0-9]+)*\/)?[a-z0-9]+(?:-[a-z0-9]+)*$/;
const PACKAGE_LENGTH_LIMIT = 214;
const VERSION = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const MANIFEST_LIMIT = 256 * 1024;
const VERSION_ENTRY_LIMIT = 64;
const TOOL_LIMIT = 32;
const VERSION_READ_LIMIT = 128;
const LAYOUTS = [["lib", "node_modules"], ["node_modules"]];
const BACKEND_METADATA = new Set([".mise.backend.toml", ".mise.backend.json", ".mise.backend"]);
const missing: ScannerGap = {
  status: "missing",
  reason: "the configured mise Kit npm tool package was not found",
};
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "the configured mise Kit npm tool uses an unsupported version or installation layout",
};
const unsupportedRef: ScannerGap = {
  status: "unsupported",
  reason: "a configured mise npm tool uses an unsupported package ref",
};
const collision: ScannerGap = {
  status: "unsupported",
  reason: "configured mise npm tool refs map to the same installation directory",
};
const unavailable: ScannerGap = {
  status: "unavailable",
  reason:
    "the configured mise Kit npm tool inventory could not be read or changed during observation",
};
const malformed: ScannerGap = {
  status: "malformed",
  reason:
    "the installed mise Kit npm tool manifest does not verify the expected package and version",
};
const ambiguous: ScannerGap = {
  status: "partial",
  reason: "multiple installed manifest paths claim the same mise Kit npm tool version",
};
const limited: ScannerGap = {
  status: "partial",
  reason: "the configured mise Kit npm tool inventory reached its entry limit",
};
const oversized: ScannerGap = {
  status: "unsupported",
  reason: "the installed mise Kit npm tool manifest exceeds the read limit",
};
const incomplete: ScannerGap = {
  status: "partial",
  reason: "the configured mise Kit npm tool installation is marked incomplete",
};

type Roots = { home: string; env: NodeJS.ProcessEnv };
type Directory = { path: string; stat: BigIntStats };
type Tool = { name: string; folder: string; selector: string };
type NoteGap = (gap: ScannerGap) => void;
type VersionBudget = { remaining: number };

class InventoryError extends Error {
  constructor(readonly gap: ScannerGap) {
    super(gap.reason);
  }
}

export function hasConfiguredMiseNpmTools(tools?: ToolConfig): boolean {
  return Object.keys(tools ?? {}).some((ref) => ref.startsWith(PREFIX));
}

function parseTool(ref: string, selector: string): Tool | undefined {
  const name = ref.slice(PREFIX.length);
  if (name.length > PACKAGE_LENGTH_LIMIT || !PACKAGE.test(name)) return undefined;
  const folder = "npm-" + name.replace(/^@/, "").replace("/", "-");
  return { name, folder, selector };
}

function isConcreteVersion(version: string): boolean {
  return version.length <= 64 && VERSION.test(version);
}

function selectedTools(tools: ToolConfig, note: NoteGap): Tool[] {
  const byFolder = new Map<string, Tool | null>();
  let count = 0;
  for (const ref of Object.keys(tools)) {
    if (!ref.startsWith(PREFIX)) continue;
    if (count++ === TOOL_LIMIT) {
      note(limited);
      break;
    }
    const tool = parseTool(ref, tools[ref]);
    if (!tool) {
      note(unsupportedRef);
    } else if (byFolder.has(tool.folder)) {
      byFolder.set(tool.folder, null);
      note(collision);
    } else {
      byFolder.set(tool.folder, tool);
    }
  }
  return [...byFolder.values()].filter((tool) => tool !== null);
}

function installRoot({ env, home }: Roots): string {
  const data =
    env.MISE_DATA_DIR || join(env.XDG_DATA_HOME || join(home, ".local", "share"), "mise");
  const root = env.MISE_INSTALLS_DIR || join(data, "installs");
  if (!isAbsolute(root)) throw new InventoryError(unsupported);
  return root;
}

function directory(path: string): Directory | undefined {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat) return undefined;
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new InventoryError(unsupported);
  return { path, stat };
}

function verifyDirectories(dirs: Directory[]): void {
  for (const { path, stat } of dirs) {
    const current = directory(path);
    if (!current || !sameFileObservation(stat, current.stat)) throw new InventoryError(unavailable);
  }
}

/** Check the observed directory ancestry as well as the opened manifest. */
function manifestMatches(
  ancestry: Directory[],
  parts: string[],
  name: string,
  version: string,
): boolean {
  const dirs = [...ancestry];
  for (const part of [...parts, ...name.split("/")]) {
    const current = directory(join(dirs.at(-1)!.path, part));
    if (!current) return false;
    dirs.push(current);
  }
  const path = join(dirs.at(-1)!.path, "package.json");
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!stat) return false;
  if (!stat.isFile() || stat.isSymbolicLink()) throw new InventoryError(unsupported);
  if (stat.size > BigInt(MANIFEST_LIMIT)) throw new InventoryError(oversized);
  verifyDirectories(dirs);
  const bytes = readRegularFileBytesIfPresent(path, MANIFEST_LIMIT, stat);
  verifyDirectories(dirs);
  if (!bytes) throw new InventoryError(unavailable);
  const parsed = parseJsonObject(bytes, MANIFEST_LIMIT);
  if ("issues" in parsed || parsed.value.name !== name || parsed.value.version !== version) {
    throw new InventoryError(malformed);
  }
  return true;
}

function report(error: unknown): ScannerGap {
  return error instanceof InventoryError ? error.gap : unavailable;
}

function observeVersion(
  root: Directory[],
  name: string,
  version: string,
  note: NoteGap,
): GlobalPackage {
  const dir = directory(join(root.at(-1)!.path, version));
  if (!dir) throw new InventoryError(missing);
  if (lstatSync(join(dir.path, "incomplete"), { throwIfNoEntry: false })) {
    throw new InventoryError(incomplete);
  }
  let matches = 0;
  let gap: ScannerGap | undefined;
  for (const layout of LAYOUTS) {
    try {
      if (manifestMatches([...root, dir], layout, name, version)) matches++;
    } catch (err) {
      gap ??= report(err);
    }
  }
  if (matches === 0) throw new InventoryError(gap ?? missing);
  if (gap) note(gap);
  if (matches > 1) note(ambiguous);
  return { name, version, where: [MISE_KIT_NPM_TOOL_ORIGIN] };
}

function concreteVersions(selector: string, path: string, note: NoteGap): string[] {
  if (selector !== "latest") return [selector];
  const dir = opendirSync(path);
  const found: string[] = [];
  try {
    for (let i = 0; ; i++) {
      const entry = dir.readSync();
      if (!entry) break;
      if (i === VERSION_ENTRY_LIMIT) {
        note(limited);
        break;
      }
      if (isConcreteVersion(entry.name)) {
        found.push(entry.name);
      } else if (!entry.isFile() || !BACKEND_METADATA.has(entry.name)) {
        note(unsupported);
      }
    }
  } finally {
    dir.closeSync();
  }
  return found.sort();
}

function observedRoots(roots: Roots): Directory[] {
  const requested = directory(installRoot(roots));
  if (!requested) throw new InventoryError(missing);
  const store = directory(realpathSync.native(requested.path));
  if (!store || !sameFileObservation(requested.stat, store.stat)) {
    throw new InventoryError(unavailable);
  }
  return [requested, store];
}

function observeTool(
  root: Directory[],
  tool: Tool,
  budget: VersionBudget,
  note: NoteGap,
): GlobalPackage[] {
  if (tool.selector !== "latest" && !isConcreteVersion(tool.selector)) {
    throw new InventoryError(unsupported);
  }
  const packages: GlobalPackage[] = [];
  const dir = directory(join(root.at(-1)!.path, tool.folder));
  if (!dir) throw new InventoryError(missing);
  const ancestry = [...root, dir];
  for (const version of concreteVersions(tool.selector, dir.path, note)) {
    if (budget.remaining === 0) {
      note(limited);
      break;
    }
    budget.remaining--;
    try {
      packages.push(observeVersion(ancestry, tool.name, version, note));
    } catch (err) {
      note(report(err));
    }
  }
  try {
    verifyDirectories(ancestry);
  } catch (err) {
    note(report(err));
  }
  return packages;
}

function observeTools(roots: Roots, selections: Tool[], note: NoteGap): GlobalPackage[] {
  if (!selections.length) return [];
  const root = observedRoots(roots);
  const budget: VersionBudget = { remaining: VERSION_READ_LIMIT };
  const packages: GlobalPackage[] = [];
  for (const tool of selections) {
    if (budget.remaining === 0) {
      note(limited);
      break;
    }
    const notes: { gap?: ScannerGap } = {};
    const record = (gap: ScannerGap) => {
      notes.gap ??= gap;
    };
    try {
      const observed = observeTool(root, tool, budget, record);
      if (!observed.length) record(missing);
      packages.push(...observed);
    } catch (err) {
      record(report(err));
    }
    if (notes.gap) note(notes.gap);
  }
  return packages;
}

/** Observe configured top-level npm tool manifests without executing tools or resolving latest. */
export function inventoryMiseNpmTools(
  tools: ToolConfig | undefined,
  roots: Roots,
  noteGap?: NoteGap,
): GlobalPackage[] {
  if (!tools) return [];
  const gaps = new Map<string, ScannerGap>();
  const note = (gap: ScannerGap) => {
    gaps.set(gap.reason, gap);
  };
  let packages: GlobalPackage[] = [];
  try {
    packages = observeTools(roots, selectedTools(tools, note), note);
  } catch (err) {
    note(report(err));
  }
  const [first] = gaps.values();
  if (first) {
    const status = packages.length || gaps.size > 1 ? "partial" : first.status;
    noteGap?.({ status, reason: [...gaps.keys()].join(". ") });
  }
  return packages;
}
