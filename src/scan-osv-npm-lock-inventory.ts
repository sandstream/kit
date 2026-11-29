import { scannerRecord, type ScannerGap } from "./check-scanner-evidence.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { relativePath } from "./incoming-trust/npm-lock-workspaces.js";
import { legacyNpmIdentity, npmAuditVersion } from "./npm-audit-identity.js";
import { hasGoJsonKeyAlias, parseJsonObject } from "./utils/json-object.js";

type RecordValue = Record<string, unknown>;
type LockInventory = { keys: ReadonlySet<string>; workspaceLinks?: ReadonlySet<string> };
type Slot = { prefix: string; name: string; topLevel: boolean };
type Installed = { slot: Slot; row: RecordValue };

const MAX_LOCK_BYTES = 8 * 1024 * 1024;
const MAX_ANCESTORS = 128;
const LOCK_FIELDS = ["lockfileVersion", "packages", "dependencies", "name", "version"];
const PACKAGE_FIELDS = [
  "name",
  "version",
  "link",
  "resolved",
  "integrity",
  "from",
  "inBundle",
  "bundled",
  "requires",
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "workspaces",
];
const malformed: ScannerGap = {
  status: "malformed",
  reason: "npm lockfile has an invalid or ambiguous package inventory",
};
const unsupported: ScannerGap = {
  status: "unsupported",
  reason: "npm lockfile contains a package path, identity or source Kit cannot verify",
};

/** OSV reports distinct package versions, even when several lockfile slots use that version. */
export function osvNpmIdentityKey(name: unknown, version: unknown): string | undefined {
  if (typeof name !== "string" || name.length > 214 || !packageName(name)) return undefined;
  const exact = npmAuditVersion(version);
  return exact === undefined ? undefined : JSON.stringify([name, exact]);
}

function packageRecord(value: unknown): value is RecordValue {
  return scannerRecord(value) && !hasGoJsonKeyAlias(value, PACKAGE_FIELDS);
}

function artifactPath(value: unknown): string | undefined {
  if (typeof value !== "string" || /[\\\s?#%]/u.test(value)) return undefined;
  if (value.startsWith("/") && relativePath(value.slice(1))) return value;
  if (!/^https?:\/\/[^/]/u.test(value)) return undefined;
  try {
    const url = new URL(value);
    const pathname = value.slice(value.indexOf("/", value.indexOf("//") + 2));
    if (url.username || url.password || url.pathname !== pathname) return undefined;
    return relativePath(pathname.slice(1)) ? pathname : undefined;
  } catch {
    return undefined;
  }
}

function archiveMatches(path: string, name: string, version: string): boolean {
  const basename = name.split("/").at(-1)!;
  const file = basename + "-" + version + ".tgz";
  if (path.includes("/-/")) return path.endsWith("/" + name + "/-/" + file);
  return path.endsWith(name.includes("/") ? "/" + name + "/" + file : "/" + file);
}

function supportedArtifact(row: RecordValue, name: string, version: string): boolean {
  if ([row.link, row.inBundle, row.bundled].some((item) => item !== undefined && item !== false))
    return false;
  if (row.integrity !== undefined && !(typeof row.integrity === "string" && row.integrity.trim()))
    return false;
  // npm can omit resolved for registry packages. A present source must match the package archive.
  if (row.resolved === undefined) return true;
  const path = artifactPath(row.resolved);
  return path !== undefined && archiveMatches(path, name, version);
}

function legacyPackage(slot: string, row: RecordValue) {
  const identity = legacyNpmIdentity(slot, row.version);
  if (!identity || (row.name !== undefined && row.name !== identity.name)) return undefined;
  const { name } = identity;
  const version = npmAuditVersion(identity.version);
  const key = osvNpmIdentityKey(name, version);
  if (!key || !version || !supportedArtifact(row, name, version)) return undefined;
  if (row.from !== undefined && row.from !== slot + "@" + identity.version) return undefined;
  return { key, name };
}

function legacyInventory(lock: RecordValue): LockInventory | ScannerGap {
  if (Object.hasOwn(lock, "packages")) return malformed;
  const keys = new Set<string>();
  if (lock.dependencies === undefined) return { keys };
  if (!scannerRecord(lock.dependencies)) return malformed;
  const pending = [{ parent: "", dependencies: lock.dependencies }];
  const rows = new Map<string, RecordValue>();
  const names = new Map<string, string>();
  for (const { parent, dependencies } of pending) {
    for (const [slot, row] of Object.entries(dependencies)) {
      if (!packageRecord(row)) return malformed;
      const path = dependencyPath(parent, slot);
      const entry = legacyPackage(slot, row);
      if (!entry || !physicalPackagePath(path)) return unsupported;
      keys.add(entry.key);
      rows.set(path, row);
      names.set(path, entry.name);
      if (row.dependencies === undefined) continue;
      if (!scannerRecord(row.dependencies)) return malformed;
      pending.push({ parent: path, dependencies: row.dependencies });
    }
  }
  return verifyRows(rows, names, ["requires"]) ? { keys } : malformed;
}

function physicalPackagePath(path: string): boolean {
  return relativePath(path) && !/[*[\]{}!]/u.test(path);
}

function installedSlot(path: string): Slot | undefined {
  const parts = path.split("/");
  const first = parts.indexOf("node_modules");
  if (first < 0) return undefined;
  const prefix = parts.slice(0, first).join("/");
  const stack = parts
    .slice(first + 1)
    .join("/")
    .split("/node_modules/");
  if (stack.some((part) => !packageName(part))) return undefined;
  return { prefix, name: stack.at(-1)!, topLevel: first === 0 && stack.length === 1 };
}

function readWorkspacePatterns(value: unknown): string[] | undefined {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 128) return undefined;
  const patterns: string[] = [];
  for (const path of value) {
    if (typeof path !== "string" || !relativePath(path)) return undefined;
    if (path.split("/").some((part) => part !== "*" && /[*[\]{}!]|[@+]\(/u.test(part)))
      return undefined;
    patterns.push(path);
  }
  return patterns;
}

function matchesWorkspace(path: string, patterns: readonly string[]): boolean {
  const components = path.split("/");
  return patterns.some((pattern) => {
    const parts = pattern.split("/");
    return (
      parts.length === components.length &&
      parts.every((part, index) => part === "*" || part === components[index])
    );
  });
}

function splitPackages(packages: RecordValue) {
  const installed = new Map<string, Installed>();
  const workspaces = new Map<string, RecordValue>();
  for (const [path, row] of Object.entries(packages)) {
    if (!packageRecord(row)) return malformed;
    if (path === "") continue;
    if (!physicalPackagePath(path)) return unsupported;
    const slot = installedSlot(path);
    if (slot) installed.set(path, { slot, row });
    else if (path.split("/").includes("node_modules")) return unsupported;
    else workspaces.set(path, row);
  }
  return { installed, workspaces };
}

function localWorkspaceLink(
  { slot, row }: Installed,
  workspaces: ReadonlyMap<string, RecordValue>,
): string | undefined {
  if (!slot.topLevel || typeof row.resolved !== "string") return undefined;
  const target = workspaces.get(row.resolved);
  if (!target || target.name !== slot.name) return undefined;
  if (Object.keys(row).some((field) => field !== "link" && field !== "resolved")) return undefined;
  return row.resolved;
}

function workspaceKey(row: RecordValue): string | undefined {
  if (
    ["resolved", "integrity", "link", "inBundle", "bundled"].some((field) =>
      Object.hasOwn(row, field),
    )
  )
    return undefined;
  return osvNpmIdentityKey(row.name, row.version);
}

function addWorkspacePackages(
  keys: Set<string>,
  workspaces: ReadonlyMap<string, RecordValue>,
  targets: ReadonlySet<string>,
  patterns: readonly string[],
): ScannerGap | undefined {
  for (const [path, row] of workspaces) {
    if (!targets.has(path) || !matchesWorkspace(path, patterns)) return unsupported;
    const key = workspaceKey(row);
    if (!key) return unsupported;
    keys.add(key);
  }
  if (patterns.some((pattern) => !pattern.includes("*") && !workspaces.has(pattern)))
    return unsupported;
  return undefined;
}

function declaredDependencies(row: RecordValue, section: string): Map<string, string> | undefined {
  const value = row[section];
  const dependencies = new Map<string, string>();
  if (value === undefined) return dependencies;
  if (!scannerRecord(value)) return undefined;
  for (const [name, spec] of Object.entries(value)) {
    if (!packageName(name) || typeof spec !== "string" || spec.trim() === "") return undefined;
    dependencies.set(name, spec);
  }
  return dependencies;
}

function dependencyPath(owner: string, name: string): string {
  return (owner === "" ? "" : owner + "/") + "node_modules/" + name;
}

function nearestDependency(
  names: ReadonlyMap<string, string>,
  owner: string,
  name: string,
): string | undefined {
  for (let level = 0; level <= MAX_ANCESTORS; level++) {
    if (owner !== "node_modules" && !owner.endsWith("/node_modules")) {
      const match = names.get(dependencyPath(owner, name));
      if (match !== undefined) return match;
    }
    if (owner === "") return undefined;
    owner = owner.slice(0, Math.max(0, owner.lastIndexOf("/")));
  }
  return undefined;
}

function dependencyIdentity(name: string, spec: string): string | undefined {
  if (!spec.startsWith("npm:")) return name;
  const alias = /^npm:((?:@[^/]+\/)?[^@]+)@.+$/u.exec(spec)?.[1];
  return alias && packageName(alias) ? alias : undefined;
}

function verifyDeclaredDependencies(
  path: string,
  row: RecordValue,
  names: ReadonlyMap<string, string>,
  sections: readonly string[],
): boolean {
  const optional = declaredDependencies(row, "optionalDependencies");
  if (!optional) return false;
  for (const section of sections) {
    const required = declaredDependencies(row, section);
    if (!required) return false;
    for (const [name, spec] of required) {
      if (optional.has(name)) continue;
      const expected = dependencyIdentity(name, spec);
      if (!expected || nearestDependency(names, path, name) !== expected) return false;
    }
  }
  return true;
}

function verifyRows(
  rows: Iterable<readonly [string, RecordValue]>,
  names: ReadonlyMap<string, string>,
  sections: readonly string[],
): boolean {
  for (const [path, row] of rows) {
    if (!verifyDeclaredDependencies(path, row, names, sections)) return false;
  }
  return true;
}

function addInstalledPackages(
  keys: Set<string>,
  installed: ReadonlyMap<string, Installed>,
  workspaces: ReadonlyMap<string, RecordValue>,
) {
  const workspaceLinks = new Set<string>();
  const targets = new Set<string>();
  const names = new Map<string, string>();
  for (const [path, entry] of installed) {
    const { slot, row } = entry;
    if (row.link === true) {
      const target = localWorkspaceLink(entry, workspaces);
      if (!target) return unsupported;
      targets.add(target);
      workspaceLinks.add(slot.name);
      names.set(path, slot.name);
      continue;
    }
    if (slot.prefix && !workspaces.has(slot.prefix)) return unsupported;
    const name = row.name === undefined ? slot.name : row.name;
    const version = npmAuditVersion(row.version);
    const key = osvNpmIdentityKey(name, version);
    if (typeof name !== "string" || !version || !key || !supportedArtifact(row, name, version))
      return unsupported;
    keys.add(key);
    names.set(path, name);
  }
  return { targets, workspaceLinks, names };
}

function verifyModernEdges(
  root: RecordValue,
  workspaces: ReadonlyMap<string, RecordValue>,
  installed: ReadonlyMap<string, Installed>,
  names: ReadonlyMap<string, string>,
): boolean {
  const projects = [["", root] as const, ...workspaces];
  return (
    verifyRows(projects, names, ["dependencies", "devDependencies"]) &&
    [...installed].every(([path, { row }]) =>
      verifyDeclaredDependencies(path, row, names, ["dependencies"]),
    )
  );
}

function modernInventory(packages: unknown): LockInventory | ScannerGap {
  if (!scannerRecord(packages) || !packageRecord(packages[""])) return malformed;
  const root = packages[""];
  const patterns = readWorkspacePatterns(root.workspaces);
  if (!patterns) return unsupported;
  const slots = splitPackages(packages);
  if ("status" in slots) return slots;
  const { installed, workspaces } = slots;
  const keys = new Set<string>();
  const links = addInstalledPackages(keys, installed, workspaces);
  if ("status" in links) return links;
  const workspaceGap = addWorkspacePackages(keys, workspaces, links.targets, patterns);
  if (workspaceGap) return workspaceGap;
  if (!verifyModernEdges(root, workspaces, installed, links.names)) return malformed;
  return { keys, ...(links.workspaceLinks.size > 0 && { workspaceLinks: links.workspaceLinks }) };
}

/** Inventory the lock bytes independently of the scanner report. */
export function readOsvNpmLockInventory(bytes: Buffer): LockInventory | ScannerGap {
  const result = parseJsonObject(bytes, MAX_LOCK_BYTES);
  if ("issues" in result || hasGoJsonKeyAlias(result.value, LOCK_FIELDS)) return malformed;
  const lock = result.value;
  if (lock.lockfileVersion === 1) return legacyInventory(lock);
  if (lock.lockfileVersion === 2 || lock.lockfileVersion === 3)
    return modernInventory(lock.packages);
  return { status: "unsupported", reason: "npm lockfile uses an unsupported format version" };
}
