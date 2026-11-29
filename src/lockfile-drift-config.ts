import {
  observeCiNpmInstalls,
  type CiNpmInstallObservation,
} from "./ci-npm-install-observation.js";
import { parseCiNpmCommand, type CiNpmInstallFlags } from "./ci-npm-install-profile.js";

interface TextSource {
  readonly file: string;
  readonly text: string;
}

interface LockfileDriftConfigInput {
  readonly workflows: readonly TextSource[];
  readonly npmrc: readonly TextSource[];
}

interface Position {
  readonly file: string;
  readonly line: number;
}

interface NpmrcOption extends Position {
  readonly key: string;
}

type NpmrcIssue = { readonly file: string; readonly line?: number };

interface Evidence {
  readonly ci: CiNpmInstallObservation;
  readonly npmrc: readonly NpmrcOption[];
  readonly npmrcIssue?: NpmrcIssue;
}

type ConfigGap =
  | "invalid-lock-root"
  | "ci-install-unobserved"
  | "ci-install-incomplete"
  | "ambiguous-npmrc-scope"
  | "unsupported-npmrc"
  | "ambiguous-install-groups"
  | "conflicting-effective-profiles";

export type LockfileDriftConfig =
  | {
      readonly status: "observed";
      readonly profile: CiNpmInstallFlags;
      readonly regenerationFlags: readonly string[] | null;
      readonly evidence: Evidence;
    }
  | { readonly status: "unverified"; readonly reason: ConfigGap; readonly evidence: Evidence };

const emptyProfile: CiNpmInstallFlags = { graph: {}, profile: {} };
const MAX_NPMRC_LENGTH = 16 * 1024;
const MAX_NPMRC_FILES = 64;
const MAX_NPMRC_OPTIONS = 128;

function relativeDirectory(value: string): boolean {
  return (
    value.length <= 512 &&
    value
      .split("/")
      .every((part) => /^[A-Za-z0-9_.-]+$/.test(part) && part !== "." && part !== "..")
  );
}

function npmrcDirectory(file: string): string | null {
  if (file === ".npmrc") return ".";
  if (!file.endsWith("/.npmrc")) return null;
  const directory = file.slice(0, -"/.npmrc".length);
  return relativeDirectory(directory) ? directory : null;
}

/** npm chooses one project rc at its local prefix. A workspace parent can change that prefix. */
function selectNpmrc(sources: readonly TextSource[], root: string): TextSource | null | undefined {
  if (sources.length > MAX_NPMRC_FILES) return null;
  let selected: TextSource | undefined;
  for (const source of sources) {
    const directory = npmrcDirectory(source.file);
    if (
      directory === null ||
      (directory !== root && (directory === "." || root.startsWith(directory + "/")))
    )
      return null;
    if (directory !== root) continue;
    if (selected) return null;
    selected = source;
  }
  return selected;
}

interface NpmrcEntry {
  readonly key: string;
  readonly word: string;
  readonly array: boolean;
}

function npmrcEntry(line: string): NpmrcEntry | null {
  const match = /^([a-z][a-z-]*)(\[\])?[ \t]*=[ \t]*([a-z]+)[ \t]*(?:[;#].*)?$/.exec(line);
  if (!match) return null;
  const [, key, array, value] = match;
  if (array && key !== "include" && key !== "omit") return null;
  const word = `--${key}=${value}`;
  const flags = parseCiNpmCommand(`npm install ${word}`)?.[0]?.flags;
  if (!flags || !(Object.hasOwn(flags.graph, key) || Object.hasOwn(flags.profile, key)))
    return null;
  return { key, word, array: Boolean(array) };
}

interface NpmrcObservation {
  readonly flags: CiNpmInstallFlags;
  readonly options: readonly NpmrcOption[];
  readonly issue?: NpmrcIssue;
}

function supportedRcText(text: string): boolean {
  return text.length <= MAX_NPMRC_LENGTH && !/[\x00-\x08\x0b\x0c\x0e-\x1f]|\r(?!\n)/.test(text);
}

function ambiguousOption(entry: NpmrcEntry, seen: ReadonlyMap<string, boolean>): boolean {
  const earlier = seen.get(entry.key);
  return earlier !== undefined && !(earlier && entry.array);
}

function npmrcOptions({ file, text }: TextSource) {
  const seen = new Map<string, boolean>();
  const words: string[] = [];
  const options: NpmrcOption[] = [];
  let issue: NpmrcIssue | undefined;
  for (const [offset, value] of text.split(/\r?\n/).entries()) {
    const line = value.trim();
    if (line === "" || /^[#;]/.test(line)) continue;
    const entry = npmrcEntry(line);
    if (!entry || ambiguousOption(entry, seen) || words.length >= MAX_NPMRC_OPTIONS) {
      issue ??= { file, line: offset + 1 };
      continue;
    }
    seen.set(entry.key, entry.array);
    words.push(entry.word);
    options.push({ file, line: offset + 1, key: entry.key });
  }
  return { words, options, issue };
}

function readNpmrc(source: TextSource | undefined): NpmrcObservation {
  if (!source) return { flags: emptyProfile, options: [] };
  const { file, text } = source;
  if (!supportedRcText(text)) return { flags: emptyProfile, options: [], issue: { file } };
  const { words, options, issue: parseIssue } = npmrcOptions(source);
  const flags = parseCiNpmCommand(["npm install", ...words].join(" "))?.[0]?.flags;
  const issue = parseIssue ?? (flags ? undefined : { file });
  return { flags: flags ?? emptyProfile, options, ...(issue && { issue }) };
}

function sortFlags<T extends object>(flags: T): T {
  const entries = Object.entries(flags).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return Object.fromEntries(entries) as T;
}

function installGroups(flags: CiNpmInstallFlags): string | null {
  const { include, omit } = flags.graph;
  const { production } = flags.profile;
  if (!include && !omit && production === undefined) return null;
  return JSON.stringify({ include, omit, production });
}

function combine(rc: CiNpmInstallFlags, cli: CiNpmInstallFlags): CiNpmInstallFlags | null {
  const projectGroups = installGroups(rc);
  const ciGroups = installGroups(cli);
  // npm flattens these aliases together. Do not infer precedence across unlike source layers.
  if (projectGroups && ciGroups && projectGroups !== ciGroups) return null;
  return {
    graph: sortFlags({ ...rc.graph, ...cli.graph }),
    profile: sortFlags({ ...rc.profile, ...cli.profile }),
  };
}

function regenerationFlags({ graph, profile }: CiNpmInstallFlags): string[] | null {
  if (profile["package-lock"] === false) return null;
  const flags = Object.entries(graph).flatMap(([key, value]) =>
    Array.isArray(value) ? value.map((item) => `--${key}=${item}`) : [`--${key}=${value}`],
  );
  if (profile.production !== undefined) flags.push(`--production=${profile.production}`);
  return flags;
}

function withoutUnrelatedInstalls(
  ci: CiNpmInstallObservation,
  root: string,
): CiNpmInstallObservation {
  const installs = ci.installs.filter(({ cwd }) => cwd === root);
  // Reconcile explicit flags after applying project rc, and ignore conflicts in other directories.
  const gaps = ci.gaps.filter(({ code }) => code !== "conflicting-install-profiles");
  return {
    status: gaps.length ? "incomplete" : installs.length ? "complete" : "unobserved",
    installs,
    gaps,
  };
}

function unverified(reason: ConfigGap, evidence: Evidence): LockfileDriftConfig {
  return { status: "unverified", reason, evidence };
}

function resolveProfiles(
  ci: CiNpmInstallObservation,
  rc: NpmrcObservation,
  evidence: Evidence,
): LockfileDriftConfig {
  let profile: CiNpmInstallFlags | undefined;
  for (const { flags } of ci.installs) {
    const effective = combine(rc.flags, flags);
    if (!effective) return unverified("ambiguous-install-groups", evidence);
    if (profile && JSON.stringify(profile) !== JSON.stringify(effective))
      return unverified("conflicting-effective-profiles", evidence);
    profile = effective;
  }
  if (!profile) return unverified("ci-install-unobserved", evidence);
  return { status: "observed", profile, regenerationFlags: regenerationFlags(profile), evidence };
}

/**
 * Compose immutable caller-supplied declarations for one exact lock root. The result is a
 * static explicit profile. Runtime defaults, user config, and actual npm execution are unknown.
 */
export function observeLockfileDriftConfig(
  input: LockfileDriftConfigInput,
  lockRoot: string,
): LockfileDriftConfig {
  const root = lockRoot === "" ? "." : lockRoot;
  if (root !== "." && !relativeDirectory(root)) {
    return unverified("invalid-lock-root", {
      ci: { status: "unobserved", installs: [], gaps: [] },
      npmrc: [],
    });
  }
  const ci = withoutUnrelatedInstalls(observeCiNpmInstalls(input.workflows), root);
  const project = selectNpmrc(input.npmrc, root);
  if (project === null) return unverified("ambiguous-npmrc-scope", { ci, npmrc: [] });
  const rc = readNpmrc(project);
  const evidence = { ci, npmrc: rc.options, ...(rc.issue && { npmrcIssue: rc.issue }) };
  if (rc.issue) return unverified("unsupported-npmrc", evidence);
  if (ci.status === "incomplete") return unverified("ci-install-incomplete", evidence);
  return resolveProfiles(ci, rc, evidence);
}
