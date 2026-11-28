import { lstatSync, opendirSync, realpathSync, type BigIntStats } from "node:fs";
import { isAbsolute, join } from "node:path";

import type { GlobalPackage } from "./check-global-packages.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import type { ToolConfig } from "./config.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

const PACKAGE = "@socketsecurity/cli";
export const MISE_KIT_NPM_SCANNER = `npm:${PACKAGE}`;
export const MISE_KIT_SCANNER_ORIGIN = "mise Kit scanner";
const TOOL_DIRECTORY = "npm-socketsecurity-cli";
const VERSION = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const MANIFEST_LIMIT = 256 * 1024;
const VERSION_ENTRY_LIMIT = 64;
const LAYOUTS = [["lib", "node_modules"], ["node_modules"]];
const BACKEND_METADATA = new Set([".mise.backend.toml", ".mise.backend.json", ".mise.backend"]);
const missing: ScannerGap = {
  status: "missing",
  reason: "the configured mise Kit scanner package was not found",
};
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "the configured mise Kit scanner uses an unsupported version or installation layout",
};
const unavailable: ScannerGap = {
  status: "unavailable",
  reason:
    "the configured mise Kit scanner inventory could not be read or changed during observation",
};
const malformed: ScannerGap = {
  status: "malformed",
  reason:
    "the installed mise Kit scanner manifest does not verify the expected package and version",
};
const ambiguous: ScannerGap = {
  status: "partial",
  reason: "multiple installed manifest paths claim the same mise Kit scanner version",
};
const limited: ScannerGap = {
  status: "partial",
  reason: "the configured mise Kit scanner inventory reached its entry limit",
};
const oversized: ScannerGap = {
  status: "unsupported",
  reason: "the installed mise Kit scanner manifest exceeds the read limit",
};
const incomplete: ScannerGap = {
  status: "partial",
  reason: "the configured mise Kit scanner installation is marked incomplete",
};

type Roots = { home: string; env: NodeJS.ProcessEnv };
type Directory = { path: string; stat: BigIntStats };

class InventoryError extends Error {
  constructor(readonly gap: ScannerGap) {
    super(gap.reason);
  }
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
function manifestMatches(ancestry: Directory[], parts: string[], version: string): boolean {
  const dirs = [...ancestry];
  for (const part of [...parts, ...PACKAGE.split("/")]) {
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
  if ("issues" in parsed || parsed.value.name !== PACKAGE || parsed.value.version !== version) {
    throw new InventoryError(malformed);
  }
  return true;
}

function report(error: unknown): ScannerGap {
  return error instanceof InventoryError ? error.gap : unavailable;
}

function observeVersion(
  root: Directory[],
  version: string,
  note: (gap: ScannerGap) => void,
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
      if (manifestMatches([...root, dir], layout, version)) matches++;
    } catch (err) {
      gap ??= report(err);
    }
  }
  if (matches === 0) throw new InventoryError(gap ?? missing);
  if (gap) note(gap);
  if (matches > 1) note(ambiguous);
  return { name: PACKAGE, version, where: [MISE_KIT_SCANNER_ORIGIN] };
}

function concreteVersions(
  selector: string,
  path: string,
  note: (gap: ScannerGap) => void,
): string[] {
  if (VERSION.test(selector) && selector.length <= 64) return [selector];
  if (selector !== "latest") throw new InventoryError(unsupported);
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
      if (VERSION.test(entry.name) && entry.name.length <= 64) {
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
  const tool = directory(join(store.path, TOOL_DIRECTORY));
  if (!tool) throw new InventoryError(missing);
  return [requested, store, tool];
}

/** Observe installed top-level npm tool manifests without executing tools or resolving latest. */
export function inventoryMiseNpmScanners(
  tools: ToolConfig | undefined,
  roots: Roots,
  noteGap?: (gap: ScannerGap) => void,
): GlobalPackage[] {
  if (!tools || !Object.hasOwn(tools, MISE_KIT_NPM_SCANNER)) return [];
  const packages: GlobalPackage[] = [];
  const notes: { gap?: ScannerGap } = {};
  const note = (problem: ScannerGap) => {
    notes.gap ??= problem;
  };
  try {
    const ancestry = observedRoots(roots);
    const versions = concreteVersions(tools[MISE_KIT_NPM_SCANNER], ancestry.at(-1)!.path, note);
    for (const version of versions) {
      try {
        packages.push(observeVersion(ancestry, version, note));
      } catch (err) {
        note(report(err));
      }
    }
    verifyDirectories(ancestry);
  } catch (err) {
    note(report(err));
  }
  if (packages.length === 0) note(missing);
  const { gap } = notes;
  if (gap) noteGap?.(packages.length ? { ...gap, status: "partial" } : gap);
  return packages;
}
