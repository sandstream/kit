import { isUtf8 } from "node:buffer";
import { isGoLocalReplacementPath } from "./osv-report.js";

type GoGap = { status: "malformed" | "unsupported" | "partial"; reason: string };
type ModuleIdentity = { name: string; key: string };
type Replacement = { target?: ModuleIdentity };
type GoInventory = {
  modulePath: string;
  requiredModulePaths: ReadonlySet<string>;
  keys: ReadonlySet<string>;
  includeGoSum: boolean;
  stdlibVersion?: string;
  unsupportedResolution: boolean;
};
type GoMod = {
  module?: string;
  go?: string;
  toolchain?: string;
  requires: Map<string, ModuleIdentity>;
  excludes: Set<string>;
  exact: Map<string, Replacement[]>;
  wildcard: Map<string, Replacement[]>;
};

const MAX_MOD_BYTES = 2 * 1024 * 1024;
const MAX_SUM_BYTES = 8 * 1024 * 1024;
const MAX_LINES = 100_000;
const MAX_LINE_LENGTH = 16 * 1024;
const MAX_MODULE_LENGTH = 512;
const MAX_VERSION_LENGTH = 128;
const MODULE_SEGMENT = /^[A-Za-z0-9._~-]+$/;
const MODULE_HOST = /^[a-z0-9][a-z0-9.-]*\.[a-z0-9.-]*[a-z0-9]$/;
const MODULE_VERSION =
  /^(0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(\+incompatible)?$/;
const GO_VERSION =
  /^(?:[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})|(?:beta|rc)[1-9]\d{0,3})?$/;
const TOOLCHAIN = /^(go[0-9.]+(?:(?:rc|beta)[0-9]+)?)(?:-[A-Za-z0-9._-]{1,64})?$/;
const H1 = /^h1:([A-Za-z0-9+/]{43}=)$/;
const MOD_BLOCKS = new Set([
  "require",
  "exclude",
  "replace",
  "retract",
  "godebug",
  "tool",
  "ignore",
]);
const MOD_SINGLE = new Set(["module", "go", "toolchain"]);
const WORK_BLOCKS = new Set(["use", "replace", "godebug"]);
const WORK_SINGLE = new Set(["go", "toolchain"]);

const malformedMod: GoGap = {
  status: "malformed",
  reason: "go.mod has invalid module declarations",
};
const unsupportedMod: GoGap = {
  status: "unsupported",
  reason: "go.mod contains an unsupported directive",
};
const malformedSum: GoGap = {
  status: "malformed",
  reason: "go.sum has invalid or conflicting checksum rows",
};
const malformedWork: GoGap = {
  status: "malformed",
  reason: "go.work has invalid workspace declarations",
};
const unsupportedWork: GoGap = {
  status: "unsupported",
  reason: "go.work contains an unsupported directive",
};

function safePath(name: string): boolean {
  if (name.length > MAX_MODULE_LENGTH) return false;
  return name
    .split("/")
    .every((part) => MODULE_SEGMENT.test(part) && !part.startsWith(".") && !part.endsWith("."));
}

function modulePath(name: string): boolean {
  return safePath(name) && MODULE_HOST.test(name.split("/", 1)[0]);
}

function pathMajor(name: string): string | null | undefined {
  if (name.startsWith("gopkg.in/")) return /\.v(0|[1-9]\d*)(?:-unstable)?$/.exec(name)?.[1];
  const major = /\/v([\d.]+)$/.exec(name)?.[1];
  if (major === undefined) return null;
  return /^(?:[2-9]|[1-9]\d+)$/.test(major) ? major : undefined;
}

function majorMatches(name: string, version: string, match: RegExpExecArray): boolean {
  const major = pathMajor(name);
  if (major === null) return match[1] === "0" || match[1] === "1" || match[3] !== undefined;
  if (major === undefined) return false;
  if (major === match[1]) return true;
  return name.startsWith("gopkg.in/") && major === "1" && version.startsWith("0.0.0-");
}

/** OSV reports the case-preserving module path and the version without its Go 'v' prefix. */
export function osvGoIdentityKey(name: unknown, version: unknown): string | undefined {
  if (
    typeof name !== "string" ||
    typeof version !== "string" ||
    version.length > MAX_VERSION_LENGTH
  )
    return undefined;
  if (!modulePath(name)) return undefined;
  const match = MODULE_VERSION.exec(version);
  if (!match || match[0] !== version || !majorMatches(name, version, match)) return undefined;
  if (match[2]?.split(".").some((part) => /^0\d+$/.test(part))) return undefined;
  return JSON.stringify([name, version]);
}

function moduleIdentity(name: string, version: string): ModuleIdentity | undefined {
  const key = version.startsWith("v") ? osvGoIdentityKey(name, version.slice(1)) : undefined;
  return key ? { name, key } : undefined;
}

function boundedLines(bytes: Buffer, maxBytes: number, malformed: GoGap): string[] | GoGap {
  const limit: GoGap = {
    status: "partial",
    reason: "Go dependency evidence exceeds its inventory limit",
  };
  if (bytes.length > maxBytes) return limit;
  if (!isUtf8(bytes)) return malformed;
  const lines = bytes.toString("utf8").split(/\r?\n/);
  if (lines.length > MAX_LINES || lines.some((line) => line.length > MAX_LINE_LENGTH)) return limit;
  return lines;
}

function unquote(token: string): string | undefined {
  if (!token.startsWith('"')) return token;
  try {
    const decoded: unknown = JSON.parse(token);
    return typeof decoded === "string" && !/[\p{Cc}\p{Cs}]/u.test(decoded) ? decoded : undefined;
  } catch {
    return undefined;
  }
}

function tokens(line: string): string[] | undefined {
  const lexer =
    /[ \t]+|\/\/.*|"(?:[^"\\\p{Cc}]|\\.)*"|=>|[()]|(?:(?!\/\/|=>)[^\s()\p{Cc}"'\x60])+/uy;
  const parts: string[] = [];
  while (lexer.lastIndex < line.length) {
    const match = lexer.exec(line);
    if (!match) return undefined;
    const word = match[0];
    if (word.startsWith("//")) break;
    if (word.startsWith(" ") || word.startsWith("\t")) continue;
    parts.push(word);
  }
  return parts;
}

function decodeArguments(tokens_: string[]): string[] | undefined {
  const words: string[] = [];
  for (const token of tokens_) {
    const word = unquote(token);
    if (word === undefined) return undefined;
    words.push(word);
  }
  return words;
}

function toolchainVersion(value: string): string | undefined {
  if (value === "default") return value;
  const version = TOOLCHAIN.exec(value)?.[1]?.slice(2);
  return version && GO_VERSION.test(version) ? version : undefined;
}

function appendRule(rules: Map<string, Replacement[]>, identity: string, replacement: Replacement) {
  const existing = rules.get(identity);
  if (existing) existing.push(replacement);
  else rules.set(identity, [replacement]);
}

function replacement(mod: GoMod, words: string[]): boolean {
  const arrow = words.indexOf("=>");
  if (arrow < 1 || arrow > 2 || words.length < arrow + 2 || words.length > arrow + 3) return false;
  const [oldName, oldVersion] = words;
  if (!modulePath(oldName)) return false;
  const old = arrow === 2 ? moduleIdentity(oldName, oldVersion) : undefined;
  if (arrow === 2 && !old) return false;
  const [name, version] = words.slice(arrow + 1);
  const target = version === undefined ? undefined : moduleIdentity(name, version);
  if (version === undefined ? !isGoLocalReplacementPath(name) : !target) return false;
  if (old) appendRule(mod.exact, old.key, { target });
  else appendRule(mod.wildcard, oldName, { target });
  return true;
}

function auxiliaryDirective(directive: string, words: string[]): boolean {
  if (directive === "retract") {
    const range = /^\[(v[^,\s]+), ?(v[^,\s]+)\]$/.exec(words.join(" "));
    if (range) return range.slice(1).every((version) => MODULE_VERSION.test(version.slice(1)));
    return words.length === 1 && words[0].startsWith("v") && MODULE_VERSION.test(words[0].slice(1));
  }
  if (words.length !== 1) return false;
  if (directive === "godebug") return /^[A-Za-z][A-Za-z0-9_]*=[A-Za-z0-9_.-]+$/.test(words[0]);
  if (directive === "tool") return safePath(words[0]);
  return words[0].length > 0 && !/[\p{Cc}]/u.test(words[0]);
}

function singleDirective(mod: GoMod, directive: string, words: string[]): boolean {
  if (words.length !== 1) return false;
  const [value] = words;
  if (directive === "module" && mod.module === undefined && safePath(value)) {
    mod.module = value;
    return true;
  }
  if (directive === "go" && mod.go === undefined && GO_VERSION.test(value)) {
    mod.go = value;
    return true;
  }
  const toolchain = directive === "toolchain" ? toolchainVersion(value) : undefined;
  if (!toolchain || mod.toolchain !== undefined) return false;
  mod.toolchain = toolchain;
  return true;
}

function applyDirective(mod: GoMod, directive: string, words: string[]): boolean {
  if (directive === "replace") return replacement(mod, words);
  if (directive === "require" || directive === "exclude") {
    const item = words.length === 2 ? moduleIdentity(words[0], words[1]) : undefined;
    if (!item) return false;
    if (directive === "require") mod.requires.set(item.key, item);
    else mod.excludes.add(item.key);
    return true;
  }
  if (MOD_BLOCKS.has(directive)) return auxiliaryDirective(directive, words);
  return singleDirective(mod, directive, words);
}

function isDelimiter(tokens_: string[], delimiter: "(" | ")"): boolean {
  return tokens_.length === 1 && tokens_[0] === delimiter;
}

function readDirectives(
  lines: string[],
  blocks: ReadonlySet<string>,
  singles: ReadonlySet<string>,
  apply: (directive: string, words: string[]) => boolean,
): "malformed" | "unsupported" | undefined {
  let block: string | undefined;
  for (const line of lines) {
    const raw = tokens(line);
    if (!raw) return "malformed";
    if (raw.length === 0) continue;
    if (block && isDelimiter(raw, ")")) {
      block = undefined;
      continue;
    }
    const directive = block ?? raw.shift()!;
    if (!blocks.has(directive) && !singles.has(directive)) return "unsupported";
    if (!block && isDelimiter(raw, "(")) {
      if (!blocks.has(directive)) return "malformed";
      block = directive;
      continue;
    }
    const words = decodeArguments(raw);
    if (!words || !apply(directive, words)) return "malformed";
  }
  return block ? "malformed" : undefined;
}

function emptyMod(): GoMod {
  return { requires: new Map(), excludes: new Set(), exact: new Map(), wildcard: new Map() };
}

function usesGoSum(version: string | undefined): boolean {
  if (version === undefined) return false;
  if (version === "default") return true;
  const [, major, minor, prerelease] = /^(\d+)\.(\d+)(rc|beta)?/.exec(version)!;
  return major === "1" && (Number(minor) < 17 || (minor === "17" && prerelease !== undefined));
}

function resolvedKey(mod: GoMod, item: ModuleIdentity): string | undefined {
  const exact = mod.exact.get(item.key);
  const wildcard = mod.wildcard.get(item.name);
  const count = (exact?.length ?? 0) + (wildcard?.length ?? 0);
  if (count === 0) return item.key;
  const target = (exact?.[0] ?? wildcard?.[0])?.target;
  if (count !== 1 || !target) return undefined;
  // An overlapping wildcard can apply to the emitted replacement under the native extractor.
  if (target.name !== item.name && mod.wildcard.has(target.name)) return undefined;
  return target.key;
}

function collectGoMod(mod: GoMod, modulePath: string): GoInventory {
  const effectiveVersion = mod.toolchain ?? mod.go;
  const includeGoSum = usesGoSum(effectiveVersion);
  const keys = new Set<string>();
  const requiredModulePaths = new Set<string>();
  let unsupportedResolution =
    effectiveVersion === "default" ||
    (effectiveVersion === undefined && mod.requires.size > 0) ||
    (includeGoSum && mod.excludes.size > 0);
  for (const item of mod.requires.values()) {
    requiredModulePaths.add(item.name);
    const key = resolvedKey(mod, item);
    if (key) keys.add(key);
    if (!key || mod.excludes.has(item.key)) unsupportedResolution = true;
  }
  const stdlibVersion = effectiveVersion === "default" ? undefined : effectiveVersion;
  return {
    modulePath,
    requiredModulePaths,
    keys,
    includeGoSum,
    ...(stdlibVersion && { stdlibVersion }),
    unsupportedResolution,
  };
}

export function readOsvGoModInventory(bytes: Buffer): GoInventory | GoGap {
  const lines = boundedLines(bytes, MAX_MOD_BYTES, malformedMod);
  if (!Array.isArray(lines)) return lines;
  const mod = emptyMod();
  const gap = readDirectives(lines, MOD_BLOCKS, MOD_SINGLE, (directive, words) =>
    applyDirective(mod, directive, words),
  );
  if (gap === "unsupported") return unsupportedMod;
  if (gap || !mod.module) return malformedMod;
  return collectGoMod(mod, mod.module);
}

/** Workspace paths are declarations. The caller binds them to observed local directories. */
export function readOsvGoWorkInventory(
  bytes: Buffer,
): { uses: readonly string[]; hasOverrides: boolean } | GoGap {
  const lines = boundedLines(bytes, MAX_MOD_BYTES, malformedWork);
  if (!Array.isArray(lines)) return lines;
  const workspace = emptyMod();
  const uses: string[] = [];
  const gap = readDirectives(lines, WORK_BLOCKS, WORK_SINGLE, (directive, words) => {
    if (directive !== "use") return applyDirective(workspace, directive, words);
    if (words.length !== 1 || !words[0]) return false;
    uses.push(words[0]);
    return true;
  });
  if (gap === "unsupported") return unsupportedWork;
  if (gap) return malformedWork;
  return { uses, hasOverrides: workspace.exact.size > 0 || workspace.wildcard.size > 0 };
}

function sumRow(line: string) {
  const parts = line.split(/[ \t]+/);
  if (parts.length !== 3) return undefined;
  const [name, rawVersion, hash] = parts;
  const modOnly = rawVersion.endsWith("/go.mod");
  const version = modOnly ? rawVersion.slice(0, -"/go.mod".length) : rawVersion;
  const item = moduleIdentity(name, version);
  const checksum = H1.exec(hash)?.[1];
  if (!item || !checksum || Buffer.from(checksum, "base64").toString("base64") !== checksum)
    return undefined;
  return { key: item.key, hash, modOnly };
}

/** A /go.mod hash authenticates metadata only. It is not an archive package observation. */
export function readOsvGoSumInventory(bytes: Buffer): { keys: ReadonlySet<string> } | GoGap {
  const lines = boundedLines(bytes, MAX_SUM_BYTES, malformedSum);
  if (!Array.isArray(lines)) return lines;
  const keys = new Set<string>();
  const checksums = new Map<string, string>();
  for (const input of lines) {
    const line = input.replace(/^[ \t]+|[ \t]+$/g, "");
    if (!line) continue;
    const row = sumRow(line);
    if (!row) return malformedSum;
    const observation = row.key + (row.modOnly ? "/go.mod" : "");
    const prior = checksums.get(observation);
    if (prior && prior !== row.hash) return malformedSum;
    checksums.set(observation, row.hash);
    if (!row.modOnly) keys.add(row.key);
  }
  return { keys };
}
