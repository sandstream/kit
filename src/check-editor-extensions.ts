/**
 * `kit check` row: is an installed editor extension on OSV's list of malicious ones?
 *
 * Nx Console 18.95.0 read credentials as soon as a folder was opened, and releases of two Checkmarx
 * extensions and a Trivy one were hijacked too (kit-research `osv-dev-vs-kit`). An extension runs
 * with the user's rights and updates itself, so a check at install time is not enough: this one
 * compares what is installed, each run.
 *
 * Read: `extensions.json` in the extension folder of each VS Code-based editor below. The editor
 * keeps the id, the version and whether it came from a file there. Compared with OSV's whole list
 * (`editor-extension-records.ts`), so no extension name leaves the machine.
 *
 * A listed version fails. A version before the release that ended the malicious ones, or a version
 * listed only for the other registry, is a warning. Not listed is not the same as safe, and the row
 * says so. `KIT_ADVISORIES=0` turns the lookup off. JetBrains and Zed extensions are not read.
 */
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
  defaultExtensionListDeps,
  EXTENSION_ID,
  loadExtensionList,
  recordHit,
  type ExtensionList,
  type ExtensionListDeps,
  type ExtensionRecord,
  type ExtensionRegistry,
} from "./editor-extension-records.js";
import {
  reportedFindingLabels,
  validatedFindingLabel,
  type FindingSource,
} from "./reported-source-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const NAME = "editor extensions";
const BASE = { category: "supply-chain", name: NAME } as const;
const MAX_BYTES = 16 * 1024 * 1024;
const SHOWN = 5;

interface Editor {
  name: string;
  dir: string;
  registry: ExtensionRegistry;
}

/** The editors' own folder names under the home directory. Cursor, VSCodium and forks use Open VSX. */
const EDITORS: readonly Editor[] = [
  { name: "VS Code", dir: ".vscode", registry: "marketplace" },
  { name: "VS Code Insiders", dir: ".vscode-insiders", registry: "marketplace" },
  { name: "VS Code Server", dir: ".vscode-server", registry: "marketplace" },
  { name: "VSCodium", dir: ".vscode-oss", registry: "open-vsx" },
  { name: "Cursor", dir: ".cursor", registry: "open-vsx" },
  { name: "Cursor Server", dir: ".cursor-server", registry: "open-vsx" },
  { name: "Windsurf", dir: ".windsurf", registry: "open-vsx" },
  { name: "Antigravity", dir: ".antigravity", registry: "open-vsx" },
];

interface InstalledExtension {
  editor: string;
  registry: ExtensionRegistry;
  id: string;
  version: string;
}

interface Inventory {
  editors: string[];
  extensions: InstalledExtension[];
  /** Editors whose list is there and could not be read whole. */
  unread: string[];
}

/** The extensions one `extensions.json` lists, or null when some entry does not read. Pure. */
function parseInstalled(text: string, editor: Omit<Editor, "dir">) {
  let rows: unknown;
  try {
    rows = JSON.parse(text);
  } catch {
    return { extensions: [], whole: false };
  }
  if (!Array.isArray(rows)) return { extensions: [], whole: false };
  const extensions = rows.flatMap((row: unknown): InstalledExtension[] => {
    const r = row as { identifier?: { id?: unknown }; version?: unknown } | null;
    const id = r?.identifier?.id;
    const version = validatedFindingLabel(r?.version);
    if (typeof id !== "string" || !EXTENSION_ID.test(id) || !version) return [];
    return [{ editor: editor.name, registry: editor.registry, id: id.toLowerCase(), version }];
  });
  return { extensions, whole: extensions.length === rows.length };
}

function readInventory(home: string, env: NodeJS.ProcessEnv): Inventory {
  const out: Inventory = { editors: [], extensions: [], unread: [] };
  const own = env.VSCODE_EXTENSIONS?.trim();
  const folders = EDITORS.map((e) => ({ ...e, path: join(home, e.dir, "extensions") }));
  if (own) folders.push({ ...EDITORS[0], path: resolve(own) });
  for (const editor of folders) {
    let bytes: Buffer | null | undefined;
    try {
      bytes = readRegularFileBytesIfPresent(join(editor.path, "extensions.json"), MAX_BYTES);
    } catch {
      out.unread.push(editor.name);
      continue;
    }
    if (!bytes) continue;
    const { extensions, whole } = parseInstalled(bytes.toString("utf8"), editor);
    if (!whole) out.unread.push(editor.name);
    if (extensions.length > 0) out.editors.push(editor.name);
    out.extensions.push(...extensions);
  }
  return out;
}

interface Hit {
  installed: InstalledExtension;
  record: ExtensionRecord;
  /** True for a version the record names, in the registry this editor installs from. */
  certain: boolean;
}

/** The installed extensions the list says something about. Pure. */
function extensionHits(installed: InstalledExtension[], list: ExtensionRecord[]): Hit[] {
  return installed.flatMap((ext) => {
    const hits = list.flatMap((record): Hit[] => {
      const how = record.extension === ext.id ? recordHit(record, ext.version) : null;
      if (!how) return [];
      return [
        { installed: ext, record, certain: how === "listed" && record.registry === ext.registry },
      ];
    });
    // The same release listed for both registries is one finding, the certain one.
    return hits.some((h) => h.certain) ? hits.filter((h) => h.certain) : hits;
  });
}

const REGISTRY_NAME: Record<ExtensionRegistry, string> = {
  marketplace: "Microsoft's marketplace",
  "open-vsx": "Open VSX",
};

function hitText({ installed, record, certain }: Hit): string {
  const what = `${installed.id} ${installed.version} in ${installed.editor}`;
  if (certain) return `${what} is listed as malicious (${record.id})`;
  if (record.registry !== installed.registry)
    return `${what}: that release is listed as malicious on ${REGISTRY_NAME[record.registry]} (${record.id})`;
  return `${what} is older than ${record.fixed}, which ended the malicious releases (${record.id})`;
}

function hitSource({ installed, record, certain }: Hit): FindingSource {
  return {
    severity: certain ? "critical" : "medium",
    evidence: reportedFindingLabels(undefined, record.id),
    package: { ecosystem: "vscode", name: installed.id, version: installed.version },
  };
}

function hitRow(hits: Hit[], tail: string): SecurityCheckResult {
  const certain = hits.some((h) => h.certain);
  const shown = hits.slice(0, SHOWN).map(hitText).join("; ");
  const more = hits.length > SHOWN ? `; +${hits.length - SHOWN} more` : "";
  const ids = [...new Set(hits.map((h) => h.record.id))].slice(0, SHOWN);
  return {
    ...BASE,
    status: certain ? "fail" : "warn",
    severity: certain ? "critical" : "medium",
    hasFindings: true,
    detail: `${shown}${more}. ${ids.map((id) => `https://osv.dev/vulnerability/${id}`).join(" ")}${tail}`,
    findingSources: hits.map(hitSource),
    expectedReportedFindingCount: hits.length,
    suggestion: certain
      ? "uninstall it, restart the editor, and replace every key and sign-in this computer could read: the extension ran with your rights"
      : "update or uninstall it, and read the record to see whether your release was one of the malicious ones",
  };
}

const plural = (n: number, one: string): string => `${n} ${one}${n === 1 ? "" : "s"}`;

function cleanRow(found: Inventory, list: ExtensionList, tail: string): SecurityCheckResult {
  const editors = [...new Set(found.editors)].join(", ");
  return {
    ...BASE,
    status: tail ? "skip" : "pass",
    detail:
      `${plural(found.extensions.length, "extension")} in ${editors || "no editor"}: none is on OSV's list of ` +
      `${plural(list.records.length, "malicious release record")} (${list.fetchedAt.slice(0, 10)}). ` +
      `Not listed does not mean safe${tail}`,
  };
}

/** The row, or none when no editor lists an extension. `home`, `env` and `deps` are for tests. */
export async function checkEditorExtensions(
  deps: ExtensionListDeps,
  home: string = homedir(),
  env: NodeJS.ProcessEnv = process.env,
): Promise<SecurityCheckResult[]> {
  const found = readInventory(home, env);
  if (found.extensions.length === 0 && found.unread.length === 0) return [];
  if (env.KIT_ADVISORIES === "0")
    return [{ ...BASE, status: "skip", detail: "not checked: KIT_ADVISORIES=0" }];
  const { list, gap } = await loadExtensionList(deps);
  if (!list) return [{ ...BASE, status: "skip", detail: `not checked: ${gap}` }];
  const gaps = [
    gap ? `${gap}, so the list is from ${list.fetchedAt.slice(0, 10)}` : "",
    found.unread.length ? `not read whole: extensions.json of ${found.unread.join(", ")}` : "",
  ].filter(Boolean);
  const tail = gaps.length ? `; ${gaps.join("; ")}` : "";
  const hits = extensionHits(found.extensions, list.records);
  return [hits.length > 0 ? hitRow(hits, tail) : cleanRow(found, list, tail)];
}

/** `kit check`: the real lookup. A config that cannot be read counts as an air gap. */
export async function editorExtensionRows(root: string): Promise<SecurityCheckResult[]> {
  let offline: boolean;
  try {
    const { loadConfig } = await import("./config.js");
    const { resolveAirGap } = await import("./airgap/config.js");
    const { existsSync } = await import("node:fs");
    const path = join(root, ".kit.toml");
    offline = resolveAirGap(
      existsSync(path) ? (await loadConfig(path)).air_gap : undefined,
    ).enabled;
  } catch {
    offline = true;
  }
  return checkEditorExtensions(defaultExtensionListDeps(offline));
}
