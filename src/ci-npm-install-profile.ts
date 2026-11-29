import { shellSegments } from "./install-gate-words.js";
import { shellSplit } from "./utils/shellSplit.js";

const graphBooleans = [
  "legacy-peer-deps",
  "strict-peer-deps",
  "install-links",
  "workspaces",
  "include-workspace-root",
] as const;
const profileBooleans = [
  "ignore-scripts",
  "package-lock",
  "package-lock-only",
  "production",
] as const;
const strategies = ["hoisted", "nested", "shallow", "linked"] as const;
const groups = ["dev", "optional", "peer"] as const;

type GraphBoolean = (typeof graphBooleans)[number];
type ProfileBoolean = (typeof profileBooleans)[number];
type Strategy = (typeof strategies)[number];
type Group = (typeof groups)[number];

export interface CiNpmInstallFlags {
  readonly graph: Readonly<
    Partial<Record<GraphBoolean, boolean>> & {
      "install-strategy"?: Strategy;
      include?: readonly Group[];
      omit?: readonly Group[];
    }
  >;
  readonly profile: Readonly<Partial<Record<ProfileBoolean, boolean>>>;
}

export interface LiteralNpmInstall {
  readonly command: "ci" | "install";
  readonly flags: CiNpmInstallFlags;
}

const isOption = <T extends string>(items: readonly T[], value: string): value is T =>
  (items as readonly string[]).includes(value);

function readBooleans<T extends string>(items: readonly T[], values: ReadonlyMap<string, string>) {
  const normalized: Partial<Record<T, boolean>> = {};
  for (const item of items) {
    const value = values.get(item);
    if (value !== undefined) normalized[item] = value === "true";
  }
  return normalized;
}

function addGroup(groupsByFlag: Map<string, Set<Group>>, flag: string, value?: string) {
  if (value === undefined || !isOption(groups, value)) return false;
  const selected = groupsByFlag.get(flag) ?? new Set<Group>();
  selected.add(value);
  groupsByFlag.set(flag, selected);
  return true;
}

function addOption(
  options: Map<string, string>,
  groupsByFlag: Map<string, Set<Group>>,
  word: string,
) {
  const match = /^--(no-)?([a-z][a-z-]*)(?:=([a-z]+))?$/.exec(word);
  if (!match) return false;
  const [, negate, flag, value] = match;
  if (flag === "include" || flag === "omit") return !negate && addGroup(groupsByFlag, flag, value);
  const normalized = negate ? "false" : (value ?? "true");
  if (negate && value !== undefined) return false;
  const booleanFlag = isOption(graphBooleans, flag) || isOption(profileBooleans, flag);
  const supported = booleanFlag
    ? /^(true|false)$/.test(normalized)
    : flag === "install-strategy" && isOption(strategies, normalized);
  if (!supported || (options.has(flag) && options.get(flag) !== normalized)) return false;
  options.set(flag, normalized);
  return true;
}

function normalizeFlags(words: string[]): CiNpmInstallFlags | null {
  const options = new Map<string, string>();
  const groupsByFlag = new Map<string, Set<Group>>();
  for (let index = 0; index < words.length; index++) {
    let word = words[index];
    if (/^--(?:omit|include|install-strategy)$/.test(word)) {
      word += `=${words[++index] ?? ""}`;
    }
    if (!addOption(options, groupsByFlag, word)) return null;
  }
  const strategy = options.get("install-strategy");
  const include = groups.filter((group) => groupsByFlag.get("include")?.has(group));
  const omit = groups.filter((group) => groupsByFlag.get("omit")?.has(group));
  return {
    graph: {
      ...readBooleans(graphBooleans, options),
      ...(strategy && isOption(strategies, strategy) && { "install-strategy": strategy }),
      ...(include.length > 0 && { include }),
      ...(omit.length > 0 && { omit }),
    },
    profile: readBooleans(profileBooleans, options),
  };
}

const lifecycleNames = new Set(["run", "run-script", "test", "start", "stop", "--version", "-v"]);
const installAliases = new Set([
  "install",
  "i",
  "in",
  "ins",
  "inst",
  "insta",
  "instal",
  "isnt",
  "add",
]);
const ciAliases = new Set(["ci", "clean-install", "ic", "install-clean", "isntall-clean"]);

function directCommand(words: string[]): LiteralNpmInstall | null | undefined {
  if (words[0] === "echo" || (words[0] === "node" && words[1] === "--version")) return undefined;
  if (words[0] !== "npm") return null;
  const verb = words[1];
  if (lifecycleNames.has(verb)) return undefined;
  if (!installAliases.has(verb) && !ciAliases.has(verb)) return null;
  const flags = normalizeFlags(words.slice(2));
  return flags && { command: ciAliases.has(verb) ? "ci" : "install", flags };
}

/**
 * The literal subset supports direct npm commands and simple conjunctions. Unknown shell pieces
 * may change the dispatch or npm context. The caller receives a gap with no raw commands.
 */
export function parseCiNpmCommand(command: string): LiteralNpmInstall[] | null {
  const text = command.trim();
  if (text === "") return [];
  if (/^[&]|[&]$|&&\s*&&/.test(text) || /[$`;|&<>()[\]{}*?!~#\\]/.test(text.replaceAll("&&", "")))
    return null;
  const installs: LiteralNpmInstall[] = [];
  for (const segment of shellSegments(text)) {
    let words: string[];
    try {
      words = shellSplit(segment);
    } catch {
      return null;
    }
    const install = directCommand(words);
    if (install === null) return null;
    if (install) installs.push(install);
  }
  return installs;
}
