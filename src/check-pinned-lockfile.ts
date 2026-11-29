/** Check the recorded npm versions in the committed lockfile that matches the checkout. */
import { isUtf8 } from "node:buffer";
import { lstatSync, type BigIntStats } from "node:fs";
import { resolve } from "node:path";
import { exactNpmVersion } from "./incoming-trust/npm-artifact.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import {
  inspectNpmLock,
  type NpmArtifact,
  type NpmLockInventory,
  type NpmLockfileName,
} from "./incoming-trust/npm-lock.js";
import { recordedNpmVersionMatches } from "./npm-pins-range.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { exec } from "./utils/exec.js";
import { parseJsonObject } from "./utils/json-object.js";

const SHRINKWRAP = "npm-shrinkwrap.json";
const PACKAGE_LOCK = "package-lock.json";
const MANIFEST_LIMIT = 1024 * 1024;
const LOCKFILE_LIMIT = 16 * 1024 * 1024;
const OBJECT_ID = "(?:[0-9a-f]{40}|[0-9a-f]{64})";
const HEAD_ID = new RegExp(`^${OBJECT_ID}$`);
const HEAD_ENTRY = new RegExp(
  `^([0-7]{6}) (blob|tree|commit) (${OBJECT_ID}) +(\\d+|-)\t(package\\.json|npm-shrinkwrap\\.json|package-lock\\.json)$`,
);

type DepMap = Record<string, string>;
type NpmFile = NpmLockfileName | "package.json";
type GitRead = (args: string[], maxBuffer: number) => Promise<Buffer>;
type HeadFile = { regular: boolean; oid: string; size: number };

export interface NodeManifest {
  dependencies?: DepMap;
  devDependencies?: DepMap;
}

type CoverReason =
  | "the committed npm inputs at Git HEAD could not be verified"
  | "package.json changed after its dependency declarations were read"
  | "npm-shrinkwrap.json appeared while package-lock.json was checked"
  | `${NpmFile} is not a regular file in both HEAD and the checkout`
  | `${NpmFile} is not committed at HEAD`
  | `${NpmFile} is not available as a bounded regular checkout file`
  | `${NpmFile} exceeds its size limit`
  | `${NpmFile} is not valid UTF-8 in HEAD or the checkout`
  | `${NpmFile} differs from its committed HEAD bytes`
  | `${NpmLockfileName} is committed but out of sync with package.json`
  | `${NpmLockfileName} does not contain complete recorded npm dependency evidence`
  | `${NpmLockfileName} lacks an exact recorded artifact matching a dependency range`;

/** Records exact versions within the checked inputs. Does not reproduce npm resolution. */
export interface LockfileCover {
  covered?: NpmLockfileName;
  reason?: CoverReason;
}

class UnverifiedPins extends Error {
  constructor(readonly reason: CoverReason) {
    super(reason);
  }
}

function refuse(reason: CoverReason): never {
  throw new UnverifiedPins(reason);
}

function gitIn(root: string): GitRead {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^git_/i.test(key)),
  );
  return async (args, maxBuffer) => {
    const { stdout, stderr } = await exec(
      "git",
      ["--literal-pathspecs", "--no-replace-objects", ...args],
      {
        cwd: root,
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
      },
    );
    if (stderr.length) refuse("the committed npm inputs at Git HEAD could not be verified");
    return stdout;
  };
}

async function headFiles(git: GitRead): Promise<Map<string, HeadFile>> {
  const head = (await git(["rev-parse", "--verify", "HEAD^{commit}"], 4096))
    .toString("utf8")
    .trim();
  if (!HEAD_ID.test(head)) refuse("the committed npm inputs at Git HEAD could not be verified");

  const listing = await git(
    ["ls-tree", "-lz", head, "--", "package.json", SHRINKWRAP, PACKAGE_LOCK],
    4096,
  );
  if (listing.length && listing.at(-1) !== 0)
    refuse("the committed npm inputs at Git HEAD could not be verified");
  const files = new Map<string, HeadFile>();
  for (const row of listing.toString("utf8").split("\0").slice(0, -1)) {
    const entry = HEAD_ENTRY.exec(row);
    if (!entry || files.has(entry[5]))
      refuse("the committed npm inputs at Git HEAD could not be verified");
    const [, mode, type, oid, length, path] = entry;
    const regular = /^100(?:644|755)$/.test(mode) && type === "blob";
    files.set(path, { regular, oid, size: Number(length) });
  }
  return files;
}

function localFile(root: string, file: NpmFile): BigIntStats | undefined {
  try {
    return lstatSync(resolve(root, file), { bigint: true, throwIfNoEntry: false });
  } catch {
    return refuse(`${file} is not available as a bounded regular checkout file`);
  }
}

function matchCommittedContent(file: NpmFile, blob: Buffer, checkout: Buffer): void {
  if (!isUtf8(blob) || !isUtf8(checkout))
    refuse(`${file} is not valid UTF-8 in HEAD or the checkout`);
  if (blob.equals(checkout)) return;
  // Accept only checkout line-ending conversion without running Git content filters.
  const withLf = (bytes: Buffer) => bytes.toString("utf8").replaceAll("\r\n", "\n");
  if (withLf(blob) !== withLf(checkout)) refuse(`${file} differs from its committed HEAD bytes`);
}

async function matchedFile(
  git: GitRead,
  root: string,
  file: NpmFile,
  committed: HeadFile | undefined,
  local: BigIntStats | undefined,
): Promise<Buffer> {
  if (!committed) refuse(`${file} is not committed at HEAD`);
  if (!local) refuse(`${file} is not available as a bounded regular checkout file`);
  if (!local.isFile() || !committed.regular)
    refuse(`${file} is not a regular file in both HEAD and the checkout`);
  const limit = file === "package.json" ? MANIFEST_LIMIT : LOCKFILE_LIMIT;
  if (!Number.isSafeInteger(committed.size) || committed.size > limit || local.size > BigInt(limit))
    refuse(`${file} exceeds its size limit`);
  const blob = await git(["cat-file", "blob", committed.oid], Math.max(1, committed.size));
  let checkout: Buffer | null;
  try {
    checkout = readRegularFileBytesIfPresent(resolve(root, file), limit, local);
  } catch {
    return refuse(`${file} is not available as a bounded regular checkout file`);
  }
  if (!checkout || blob.length !== committed.size)
    refuse(`${file} differs from its committed HEAD bytes`);
  matchCommittedContent(file, blob, checkout);
  return checkout;
}

function stillObserved(root: string, file: NpmFile, observed: BigIntStats | undefined): void {
  const current = localFile(root, file);
  if (!observed || !current || !sameFileObservation(observed, current))
    refuse(`${file} differs from its committed HEAD bytes`);
}

function sameDeps(current: unknown, observed: DepMap = {}): boolean {
  if (current === undefined) return Object.keys(observed).length === 0;
  if (current === null || typeof current !== "object" || Array.isArray(current)) return false;
  const entries = Object.entries(current);
  return (
    entries.length === Object.keys(observed).length &&
    entries.every(([name, spec]) => Object.hasOwn(observed, name) && spec === observed[name])
  );
}

function matchManifest(bytes: Buffer, manifest: NodeManifest, observed?: Uint8Array): void {
  const parsed = parseJsonObject(bytes, MANIFEST_LIMIT);
  if (
    (observed && !bytes.equals(observed)) ||
    !("value" in parsed) ||
    !sameDeps(parsed.value.dependencies, manifest.dependencies) ||
    !sameDeps(parsed.value.devDependencies, manifest.devDependencies)
  )
    refuse("package.json changed after its dependency declarations were read");
}

function fallbackRootNames(inventory: NpmLockInventory, roots: Set<string>): string[] {
  const workspacePaths = new Set(inventory.workspaces.packages);
  const workspaceNames = new Map(
    inventory.packages
      .filter(({ path }) => workspacePaths.has(path))
      .map(({ path, name }) => [path, name]),
  );
  const local = new Set<string>();
  for (const { path, target } of inventory.links) {
    const name = target && workspaceNames.get(target);
    if (name && path === `node_modules/${name}`) local.add(name);
  }
  return [...roots].filter((name) => !local.has(name));
}

function rootVersionMatches(name: string, spec: string, installedName: string, version: string) {
  if (!spec.startsWith("npm:"))
    return name === installedName && recordedNpmVersionMatches(spec, version);
  if (spec.length > 4096) return false;
  const alias = /^npm:((?:@[^/@]+\/)?[^/@]+)@(.+)$/.exec(spec);
  return (
    alias !== null &&
    packageName(alias[1]) &&
    alias[1] === installedName &&
    recordedNpmVersionMatches(alias[2], version)
  );
}

function artifactMatches(
  artifact: NpmArtifact,
  rootName: string,
  specs: readonly string[],
): boolean {
  const { name, version, source, resolved, integrity } = artifact;
  if (!name || !version || !resolved || !integrity || !exactNpmVersion(version)) return false;
  if (source !== "registry-tarball" && source !== "remote-tarball") return false;
  return specs.every((spec) => rootVersionMatches(rootName, spec, name, version));
}

function coveredArtifacts(inventory: NpmLockInventory, names?: readonly string[]): boolean {
  const roots = new Set<string>();
  const declarations = new Map<string, string[]>();
  for (const { from, name, section, spec } of inventory.edges) {
    if (from !== "") continue;
    if (section === "dependencies" || section === "devDependencies") roots.add(name);
    const existing = declarations.get(name);
    if (existing) existing.push(spec);
    else declarations.set(name, [spec]);
  }
  const artifacts = new Map(
    inventory.artifacts.map((artifact) => [artifact.packagePath, artifact]),
  );
  return (names ?? fallbackRootNames(inventory, roots)).every((name) => {
    const specs = declarations.get(name);
    const artifact = artifacts.get(`node_modules/${name}`);
    return roots.has(name) && !!specs && !!artifact && artifactMatches(artifact, name, specs);
  });
}

function validateLock(
  input: Parameters<typeof inspectNpmLock>[0],
  names?: readonly string[],
): void {
  const inventory = inspectNpmLock(input);
  const file = input.lockfileName;
  if (
    inventory.issues.some(
      ({ code }) => code === "root-dependency-mismatch" || code === "root-identity-mismatch",
    )
  )
    refuse(`${file} is committed but out of sync with package.json`);
  if (inventory.completeness.status !== "complete")
    refuse(`${file} does not contain complete recorded npm dependency evidence`);
  if (!coveredArtifacts(inventory, names))
    refuse(`${file} lacks an exact recorded artifact matching a dependency range`);
}

export async function strictPins(root: string): Promise<boolean> {
  try {
    const { loadConfig } = await import("./config.js");
    return (await loadConfig(resolve(root, ".kit.toml"))).scan?.strict_pins === true;
  } catch {
    return false;
  }
}

export async function npmLockfileCover(
  root: string,
  manifest: NodeManifest,
  observedManifest?: Uint8Array,
  coveredNames?: readonly string[],
): Promise<LockfileCover> {
  if (await strictPins(root)) return {};
  try {
    const shrinkwrap = localFile(root, SHRINKWRAP);
    const packageLock = shrinkwrap ? undefined : localFile(root, PACKAGE_LOCK);
    if (!shrinkwrap && !packageLock) return {};
    const git = gitIn(root);
    const files = await headFiles(git);
    const file = shrinkwrap || files.has(SHRINKWRAP) ? SHRINKWRAP : PACKAGE_LOCK;
    const local = file === SHRINKWRAP ? shrinkwrap : packageLock;
    const observed = localFile(root, "package.json");
    const manifestBytes = await matchedFile(
      git,
      root,
      "package.json",
      files.get("package.json"),
      observed,
    );
    matchManifest(manifestBytes, manifest, observedManifest);
    const lockfile = await matchedFile(git, root, file, files.get(file), local);
    validateLock({ manifest: manifestBytes, lockfile, lockfileName: file }, coveredNames);
    stillObserved(root, "package.json", observed);
    stillObserved(root, file, local);
    if (file === PACKAGE_LOCK && localFile(root, SHRINKWRAP))
      refuse("npm-shrinkwrap.json appeared while package-lock.json was checked");
    return { covered: file };
  } catch (error) {
    return {
      reason:
        error instanceof UnverifiedPins
          ? error.reason
          : "the committed npm inputs at Git HEAD could not be verified",
    };
  }
}
