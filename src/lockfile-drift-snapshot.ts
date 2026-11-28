import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import type { NpmLockDriftRecords } from "./incoming-trust/npm-lock-drift.js";
import { inspectNpmLock, type NpmLockInventory } from "./incoming-trust/npm-lock.js";
import { dependencySections, object, packageName } from "./incoming-trust/npm-lock-read.js";
import { relativePath } from "./incoming-trust/npm-lock-workspaces.js";
import { exec } from "./utils/exec.js";
import { parseJsonObject } from "./utils/json-object.js";

interface TextSource {
  file: string;
  text: string;
}

export interface LockfileDriftSnapshot extends NpmLockDriftRecords {
  revision: string;
  lockPath: string;
  inventory: NpmLockInventory;
  /** Package manifests keyed relative to the lock root, including the empty key for the root. */
  manifests: Map<string, Uint8Array>;
  workflows: TextSource[];
  npmrc: TextSource[];
}

type SnapshotReason =
  | "invalid-lock-root"
  | "unresolved-ref"
  | "git-read-failed"
  | "unsupported-path"
  | "unsupported-lockfile"
  | "ambiguous-lockfile"
  | "missing-manifest"
  | "invalid-inventory"
  | "workspace-mismatch"
  | "unsupported-npmrc"
  | "input-limit"
  | "invalid-utf8";

export type LockfileDriftSnapshots =
  | { status: "read"; before: LockfileDriftSnapshot; after: LockfileDriftSnapshot }
  | { status: "unverified"; reason: SnapshotReason };

type GitTree = Map<string, { mode: string; oid: string; size: number | null }>;
type Git = (args: string[], maxBuffer: number) => Promise<Buffer>;
type ReadBlob = (file: string, limit: number) => Promise<Buffer>;
type JsonRecord = Record<string, unknown>;

const MAX_TREE_BYTES = 8 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024;
const MAX_LOCK_BYTES = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_WORKFLOW_BYTES = 256 * 1024;
const MAX_NPMRC_BYTES = 64 * 1024;
const MAX_PACKAGE_RECORDS = 20_000;
const NPM_LOCKS = ["package-lock.json", "npm-shrinkwrap.json"] as const;
const OTHER_LOCKS = ["pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"];
const MANAGER = /^npm@[^\s]+$/;
const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

class SnapshotFailure extends Error {
  constructor(readonly reason: SnapshotReason) {
    super(reason);
  }
}

function refuse(reason: SnapshotReason): never {
  throw new SnapshotFailure(reason);
}

function rootFile(root: string, file: string): string {
  return root ? `${root}/${file}` : file;
}

function portablePath(path: string): boolean {
  return (
    relativePath(path) &&
    !/[<>"*|[\]{}!]/.test(path) &&
    path
      .split("/")
      .every((part) => !/[. ]$|^\.git$|^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part))
  );
}

function portableKey(path: string): string {
  return path.toLowerCase().normalize("NFC");
}

function gitIn(cwd: string): Git {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^git_/i.test(key)),
  );
  return async (args, maxBuffer) => {
    const { stdout, stderr } = await exec("git", ["--no-replace-objects", ...args], {
      cwd,
      encoding: "buffer",
      maxBuffer,
      timeout: 5_000,
      windowsHide: true,
      env: {
        ...env,
        GIT_OPTIONAL_LOCKS: "0",
        GIT_NO_LAZY_FETCH: "1",
        GIT_ALLOW_PROTOCOL: "",
        GIT_TERMINAL_PROMPT: "0",
      },
    });
    if (stderr.length) refuse("git-read-failed");
    return stdout;
  };
}

async function revisionOf(git: Git, ref: string): Promise<string> {
  if (!ref || ref.length > 1024 || /[\x00-\x20\x7f]/.test(ref)) refuse("unresolved-ref");
  try {
    const id = (await git(["rev-parse", "--verify", "--end-of-options", `${ref}^{commit}`], 4096))
      .toString("ascii")
      .trim();
    if (COMMIT.test(id)) return id;
  } catch {
    // Unavailable refs cannot acquire a different implicit baseline.
  }
  return refuse("unresolved-ref");
}

async function treeAt(git: Git, revision: string): Promise<GitTree> {
  const bytes = await git(["ls-tree", "-rlz", "--full-tree", revision], MAX_TREE_BYTES);
  if (!isUtf8(bytes)) refuse("invalid-utf8");
  if (bytes.length && bytes.at(-1) !== 0) refuse("git-read-failed");
  const tree: GitTree = new Map();
  for (const row of bytes.toString("utf8").split("\0").slice(0, -1)) {
    const match = /^(100644|100755|120000|160000) (blob|commit) ([0-9a-f]+) +(-|\d+)\t(.+)$/s.exec(
      row,
    );
    if (!match) refuse("unsupported-path");
    const [, mode, type, oid, rawSize, path] = match;
    const size = rawSize === "-" ? null : Number(rawSize);
    if (!COMMIT.test(oid) || tree.has(path) || !validTreeEntry(mode, type, size))
      refuse("git-read-failed");
    tree.set(path, { mode, oid, size });
  }
  return tree;
}

function validTreeEntry(mode: string, type: string, size: number | null): boolean {
  if (mode === "160000") return type === "commit" && size === null;
  return type === "blob" && size !== null && Number.isSafeInteger(size) && size >= 0;
}

function assertTreeDirectory(tree: GitTree, path: string): void {
  const parts = path.split("/");
  for (let index = 1; index <= parts.length; index++) {
    if (tree.has(parts.slice(0, index).join("/"))) refuse("unsupported-path");
  }
}

function blobReader(git: Git, tree: GitTree): ReadBlob {
  let remaining = MAX_SNAPSHOT_BYTES;
  return async (file, limit) => {
    const entry = tree.get(file);
    if (
      !portablePath(file) ||
      !entry ||
      !/^100(?:644|755)$/.test(entry.mode) ||
      entry.size === null
    )
      refuse("unsupported-path");
    if (entry.size > limit || entry.size > remaining) refuse("input-limit");
    const bytes = await git(["cat-file", "blob", entry.oid], Math.max(1, entry.size));
    if (bytes.length !== entry.size) refuse("git-read-failed");
    if (!isUtf8(bytes)) refuse("invalid-utf8");
    remaining -= bytes.length;
    return bytes;
  };
}

function lockName(tree: GitTree, root: string) {
  const supported = NPM_LOCKS.filter((file) => tree.has(rootFile(root, file)));
  if (supported.length > 1) refuse("ambiguous-lockfile");
  if (!supported.length || OTHER_LOCKS.some((file) => tree.has(rootFile(root, file))))
    refuse("unsupported-lockfile");
  return supported[0];
}

function json(bytes: Uint8Array, limit: number): JsonRecord {
  const parsed = parseJsonObject(bytes, limit);
  if (!("value" in parsed)) refuse("invalid-inventory");
  return parsed.value;
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (object(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))
      refuse("invalid-inventory");
    if (Object.is(value, -0)) return "-0";
  }
  return JSON.stringify(value);
}

function fingerprint(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

const MODELED_PACKAGE_FIELDS = new Set([
  "name",
  "version",
  "resolved",
  "integrity",
  "link",
  "dev",
  "optional",
  "devOptional",
  "inBundle",
  "hasShrinkwrap",
  "hasInstallScript",
  "peerDependenciesMeta",
  ...dependencySections,
]);

function extraPeerMetadata(raw: JsonRecord): [string, unknown][] {
  if (!object(raw.peerDependenciesMeta)) return [];
  const extras: [string, unknown][] = [];
  for (const [name, value] of Object.entries(raw.peerDependenciesMeta)) {
    if (!object(value)) refuse("invalid-inventory");
    const optionalIsEdge =
      object(raw.peerDependencies) && Object.hasOwn(raw.peerDependencies, name);
    const fields = Object.entries(value).filter(([key]) => key !== "optional" || !optionalIsEdge);
    if (fields.length) extras.push([name, Object.fromEntries(fields)]);
  }
  return extras;
}

function packageMetadata(raw: JsonRecord): JsonRecord {
  const fields = Object.entries(raw).filter(([key]) => !MODELED_PACKAGE_FIELDS.has(key));
  const peers = extraPeerMetadata(raw);
  if (peers.length) fields.push(["peerDependenciesMeta", Object.fromEntries(peers)]);
  return Object.fromEntries(fields);
}

function lockRecordFingerprints(lock: JsonRecord, packages: JsonRecord) {
  const entries = Object.entries(packages);
  if (entries.length > MAX_PACKAGE_RECORDS) refuse("input-limit");
  const packageRecords = new Map<string, string>();
  const metadata = new Map<string, string>();
  for (const [path, raw] of entries) {
    if (!object(raw)) refuse("invalid-inventory");
    packageRecords.set(path, fingerprint(raw));
    metadata.set(path, fingerprint(packageMetadata(raw)));
  }
  const legacy = lock.dependencies;
  if (legacy !== undefined && !object(legacy)) refuse("invalid-inventory");
  const legacyDependencies = legacy === undefined ? null : fingerprint(legacy);
  return { packageRecords, packageMetadata: metadata, legacyDependencies };
}

function inside(path: string, directory: string): boolean {
  return !directory || path.startsWith(`${directory}/`);
}

/** TN1 supports only literal and whole-segment star patterns. An opaque entry may hide a match. */
function matchesWorkspace(path: string[], patterns: string[][], prefix = false): boolean {
  return patterns.some(
    (pattern) =>
      (prefix ? path.length <= pattern.length : path.length === pattern.length) &&
      path.every((part, index) => pattern[index] === "*" || pattern[index] === part),
  );
}

function workspaceFiles(
  tree: GitTree,
  root: string,
  inventory: NpmLockInventory,
): Map<string, string> {
  const patterns = inventory.workspaces.patterns.map((pattern) => pattern.split("/"));
  const workspaceFiles = new Map<string, string>();
  const startsAt = root ? root.length + 1 : 0;
  for (const [file, entry] of tree) {
    if (!inside(file, root)) continue;
    const path = file.slice(startsAt);
    const parts = path.split("/");
    if (
      entry.mode === "160000" ||
      (entry.mode === "120000" && matchesWorkspace(parts, patterns, true))
    )
      refuse("unsupported-path");
    if (parts.pop() !== "package.json" || !parts.length || !matchesWorkspace(parts, patterns))
      continue;
    const owner = parts.join("/");
    if (!portablePath(owner)) refuse("unsupported-path");
    workspaceFiles.set(owner, file);
  }
  if (workspaceFiles.size > 128) refuse("input-limit");
  if (new Set([...workspaceFiles.keys()].map(portableKey)).size !== workspaceFiles.size)
    refuse("unsupported-path");
  if (
    workspaceFiles.size !== inventory.workspaces.packages.length ||
    inventory.workspaces.packages.some((owner) => !workspaceFiles.has(owner))
  )
    refuse("workspace-mismatch");
  return workspaceFiles;
}

function sameStringMap(left: unknown, right: unknown, packageKeys = false): boolean {
  const a = left === undefined ? {} : left;
  const b = right === undefined ? {} : right;
  if (!object(a) || !object(b)) return false;
  return (
    Object.keys(a).length === Object.keys(b).length &&
    Object.entries(a).every(
      ([key, value]) =>
        (!packageKeys || packageName(key)) &&
        typeof value === "string" &&
        Boolean(value.trim()) &&
        Object.hasOwn(b, key) &&
        b[key] === value,
    )
  );
}

function peerOptions(value: unknown): string[] | undefined {
  if (value === undefined) return [];
  if (!object(value)) return undefined;
  const options: string[] = [];
  for (const [name, meta] of Object.entries(value)) {
    if (!packageName(name) || !object(meta)) return undefined;
    if (meta.optional === true) options.push(name);
    else if (meta.optional !== undefined && meta.optional !== false) return undefined;
  }
  return options.sort();
}

function platformValues(value: unknown): string[] | undefined {
  if (value === undefined) return [];
  if (
    !Array.isArray(value) ||
    !value.every((item) => typeof item === "string" && /^!?[\w-]+$/.test(item))
  )
    return undefined;
  return [...new Set<string>(value)].sort();
}

function sameList(a: string[] | undefined, b: string[] | undefined): boolean {
  return Boolean(a && b && a.length === b.length && a.every((value, index) => value === b[index]));
}

const INSTALL_FLAG_SCRIPTS = ["preinstall", "install", "postinstall"];
const LIFECYCLE_SCRIPTS = [
  ...INSTALL_FLAG_SCRIPTS,
  "prepublish",
  "preprepare",
  "prepare",
  "postprepare",
];

function lifecycleMatches(manifest: JsonRecord, locked: JsonRecord): boolean {
  const scripts = manifest.scripts === undefined ? {} : manifest.scripts;
  const lockScripts = locked.scripts;
  if (!object(scripts) || (lockScripts !== undefined && !object(lockScripts))) return false;
  const keys = LIFECYCLE_SCRIPTS.filter((key) => Object.hasOwn(scripts, key));
  if (keys.some((key) => typeof scripts[key] !== "string")) return false;
  if (object(lockScripts) && LIFECYCLE_SCRIPTS.some((key) => lockScripts[key] !== scripts[key]))
    return false;
  return (
    locked.hasInstallScript === undefined ||
    locked.hasInstallScript === INSTALL_FLAG_SCRIPTS.some((key) => keys.includes(key))
  );
}

function sameManifestMetadata(manifest: JsonRecord, locked: JsonRecord): boolean {
  return (
    manifest.name === locked.name &&
    manifest.version === locked.version &&
    dependencySections.every((key) => sameStringMap(manifest[key], locked[key], true)) &&
    sameList(
      peerOptions(manifest.peerDependenciesMeta),
      peerOptions(locked.peerDependenciesMeta),
    ) &&
    ["os", "cpu", "libc"].every((key) =>
      sameList(
        platformValues(manifest[key]),
        platformValues(fieldOrManifest(manifest, locked, key)),
      ),
    ) &&
    sameStringMap(manifest.engines, fieldOrManifest(manifest, locked, "engines")) &&
    lifecycleMatches(manifest, locked)
  );
}

function fieldOrManifest(manifest: JsonRecord, locked: JsonRecord, key: string): unknown {
  return Object.hasOwn(locked, key) ? locked[key] : manifest[key];
}

async function readManifests(
  tree: GitTree,
  files: ReadonlyMap<string, string>,
  records: JsonRecord,
  rootManifest: Buffer,
  read: ReadBlob,
): Promise<Map<string, Uint8Array>> {
  const manifests = new Map<string, Uint8Array>([["", rootManifest]]);
  const workspaceNames = new Set<string>();
  for (const [owner, file] of files) {
    const workspaceRoot = file.slice(0, -"/package.json".length);
    if (tree.has(rootFile(workspaceRoot, ".npmrc"))) refuse("unsupported-npmrc");
    if ([...NPM_LOCKS, ...OTHER_LOCKS].some((name) => tree.has(rootFile(workspaceRoot, name))))
      refuse("unsupported-lockfile");
    const bytes = await read(file, MAX_MANIFEST_BYTES);
    const manifest = json(bytes, MAX_MANIFEST_BYTES);
    const locked = records[owner];
    if (!object(locked) || !sameManifestMetadata(manifest, locked)) refuse("workspace-mismatch");
    const name = locked.name;
    if (typeof name !== "string" || workspaceNames.has(name) || manifest.workspaces !== undefined)
      refuse("workspace-mismatch");
    workspaceNames.add(name);
    manifests.set(owner, bytes);
  }
  return manifests;
}

function workflowPaths(tree: GitTree): string[] {
  const dir = ".github/workflows";
  assertTreeDirectory(tree, dir);
  const paths = [...tree.keys()].filter(
    (path) => path.startsWith(dir + "/") && /^[^/]+\.ya?ml$/i.test(path.slice(dir.length + 1)),
  );
  if (paths.length > 64) refuse("input-limit");
  return paths.sort();
}

async function readText(paths: string[], limit: number, read: ReadBlob): Promise<TextSource[]> {
  const seen = new Set<string>();
  const sources: TextSource[] = [];
  for (const file of paths) {
    const folded = portableKey(file);
    if (seen.has(folded)) refuse("unsupported-path");
    seen.add(folded);
    sources.push({ file, text: (await read(file, limit)).toString("utf8") });
  }
  return sources;
}

function npmrcPaths(tree: GitTree, root: string): string[] {
  const paths = [".npmrc"];
  let directory = "";
  for (const part of root ? root.split("/") : []) {
    directory = rootFile(directory, part);
    paths.push(rootFile(directory, ".npmrc"));
  }
  return paths.filter((path) => tree.has(path));
}

async function readSnapshot(
  git: Git,
  revision: string,
  root: string,
): Promise<LockfileDriftSnapshot> {
  const tree = await treeAt(git, revision);
  if (root) assertTreeDirectory(tree, root);
  const file = rootFile(root, "package.json");
  if (!tree.has(file)) refuse("missing-manifest");
  const lockfileName = lockName(tree, root);
  const lockPath = rootFile(root, lockfileName);
  const read = blobReader(git, tree);
  const manifest = await read(file, MAX_MANIFEST_BYTES);
  const lockfile = await read(lockPath, MAX_LOCK_BYTES);
  const manifestRecord = json(manifest, MAX_MANIFEST_BYTES);
  const lock = json(lockfile, MAX_LOCK_BYTES);
  const manager = manifestRecord.packageManager;
  if (manager !== undefined && (typeof manager !== "string" || !MANAGER.test(manager)))
    refuse("unsupported-lockfile");
  if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) refuse("unsupported-lockfile");
  const inventory = inspectNpmLock({ manifest, lockfile, lockfileName });
  if (inventory.completeness.status !== "complete" || !object(lock.packages))
    refuse("invalid-inventory");
  const lockedRoot = lock.packages[""];
  if (!object(lockedRoot) || !sameManifestMetadata(manifestRecord, lockedRoot))
    refuse("invalid-inventory");
  const files = workspaceFiles(tree, root, inventory);
  const manifests = await readManifests(tree, files, lock.packages, manifest, read);
  const workflows = await readText(workflowPaths(tree), MAX_WORKFLOW_BYTES, read);
  const npmrc = await readText(npmrcPaths(tree, root), MAX_NPMRC_BYTES, read);
  const records = lockRecordFingerprints(lock, lock.packages);
  return { revision, lockPath, inventory, manifests, workflows, npmrc, ...records };
}

/** Read both inputs from local immutable Git objects without loading checkout files. */
export async function readLockfileDriftSnapshots(
  cwd: string,
  baseRef: string,
  headRef: string,
  lockRoot: string,
): Promise<LockfileDriftSnapshots> {
  if (lockRoot && !portablePath(lockRoot))
    return { status: "unverified", reason: "invalid-lock-root" };
  const git = gitIn(cwd);
  try {
    const [base, head] = await Promise.all([revisionOf(git, baseRef), revisionOf(git, headRef)]);
    const before = await readSnapshot(git, base, lockRoot);
    const after = await readSnapshot(git, head, lockRoot);
    return { status: "read", before, after };
  } catch (error) {
    return {
      status: "unverified",
      reason: error instanceof SnapshotFailure ? error.reason : "git-read-failed",
    };
  }
}
