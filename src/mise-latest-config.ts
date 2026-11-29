import {
  accessSync,
  chmodSync,
  constants,
  lstatSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
  type BigIntStats,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse } from "smol-toml";
import { scannerRecord, type ScannerGap } from "./check-scanner-evidence.js";
import { markTomlStringValues } from "./toml-string-source.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { sameIdentity } from "./utils/same-file.js";

/** mise's global config file, as mise finds it (MISE_GLOBAL_CONFIG_FILE, MISE_CONFIG_DIR, XDG). */
export function globalMiseConfig(env: NodeJS.ProcessEnv, home: string): string {
  const file = env.MISE_GLOBAL_CONFIG_FILE?.trim();
  if (file) return file;
  const dir =
    env.MISE_CONFIG_DIR?.trim() ||
    join(env.XDG_CONFIG_HOME?.trim() || join(home, ".config"), "mise");
  return join(dir, "config.toml");
}

function relativeInside(root: string, file: string): string | undefined {
  const path = relative(root, file);
  if (!path || isAbsolute(path) || path.split(sep)[0] === "..") return undefined;
  return path.split(sep).join("/");
}

export function miseConfigLabel(file: string, cwd: string, home: string): string {
  const project = relativeInside(cwd, file);
  if (project) return project;
  const local = relativeInside(home, file);
  return local ? "~/" + local : file;
}

function toolVersions(value: unknown): unknown[] {
  if (Array.isArray(value)) return value.flatMap(toolVersions);
  return [scannerRecord(value) ? value.version : value];
}

function latestTools(tools: Record<string, unknown>): string[] {
  return Object.keys(tools).filter(
    (tool) => /^npm:/i.test(tool) && toolVersions(tools[tool]).includes("latest"),
  );
}

/** Compatibility for callers that only want names. The scanner preserves parse failures. */
export function latestNpmTools(toml: string): string[] {
  try {
    const { tools } = parse(toml);
    return scannerRecord(tools) ? latestTools(tools) : [];
  } catch {
    return [];
  }
}

interface Config {
  text: string;
  tools: Record<string, unknown>;
}

function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

interface ConfigPath {
  file: string;
  target: string;
  entry: BigIntStats;
  alias?: BigIntStats;
  projectRoot?: string;
}

interface ConfigSnapshot extends ConfigPath {
  bytes: Buffer;
}

function observedBytes({ file, target, entry, alias, projectRoot }: ConfigPath): Buffer | null {
  const bytes = readRegularFileBytesIfPresent(target, undefined, entry);
  if (alias) {
    if (!sameIdentity(alias, lstatSync(file, { bigint: true }))) return null;
    const resolved = realpathSync.native(file);
    if (projectRoot && !relativeInside(projectRoot, resolved)) return null;
    if (!sameIdentity(entry, lstatSync(resolved, { bigint: true }))) return null;
  }
  return bytes;
}

function readConfig(file: string, cwd?: string): ConfigSnapshot | ScannerGap | null {
  let entry: BigIntStats;
  try {
    entry = lstatSync(file, { bigint: true });
  } catch (error) {
    return missing(error) ? null : { status: "unavailable", reason: "could not inspect the file" };
  }
  const isLink = entry.isSymbolicLink();
  if (!entry.isFile() && !isLink)
    return { status: "unsupported", reason: "expected a regular configuration file" };
  try {
    const target = isLink ? realpathSync.native(file) : file;
    // The caller selects the global path. A project link can only select another project file.
    const projectRoot = isLink && cwd !== undefined ? realpathSync.native(cwd) : undefined;
    if (projectRoot && !relativeInside(projectRoot, target))
      return { status: "unsupported", reason: "configuration link points outside the project" };
    const source = isLink
      ? { file, target, entry: lstatSync(target, { bigint: true }), alias: entry, projectRoot }
      : { file, target, entry };
    if (!source.entry.isFile())
      return { status: "unsupported", reason: "expected a regular configuration file" };
    const bytes = observedBytes(source);
    if (bytes !== null) return { ...source, bytes };
  } catch {
    // The reader's diagnostics can include a local path in the original error.
  }
  return { status: "unavailable", reason: "could not read the configuration as observed" };
}

/** Replace only the file that supplied the finding. A trusted global alias stays in place. */
export function replaceMiseConfig(source: ConfigSnapshot, text: string): boolean {
  let stage: string | undefined;
  try {
    accessSync(source.target, constants.W_OK);
    stage = mkdtempSync(join(dirname(source.target), ".kit-mise-pin-"));
    const replacement = join(stage, "config.toml");
    const mode = Number(source.entry.mode) & 0o777;
    writeFileSync(replacement, text, { mode, flag: "wx" });
    chmodSync(replacement, mode);
    if (!observedBytes(source)?.equals(source.bytes)) return false;
    renameSync(replacement, source.target);
    return true;
  } catch {
    return false;
  } finally {
    if (stage) {
      try {
        rmSync(stage, { recursive: true, force: true, maxRetries: 3 });
      } catch {
        // Staging cleanup cannot change whether the target was replaced.
      }
    }
  }
}

function decodeConfig(bytes: Buffer): Config | ScannerGap {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const raw = parse(text);
    const tools = raw.tools;
    if (tools instanceof Date || (tools !== undefined && !scannerRecord(tools)))
      return { status: "unsupported", reason: "the tools declaration is not a TOML table" };
    return { text, tools: tools ?? {} };
  } catch {
    return { status: "malformed", reason: "the file is not valid UTF-8 TOML" };
  }
}

function latestValueLines(config: Config, tools: string[]): Map<string, number> {
  const lines = new Map<string, number>();
  if (!tools.length) return lines;
  const originals = tools.map((tool) => toolVersions(config.tools[tool]));
  const reserved = new Set(originals.flat().filter((version) => typeof version === "string"));
  const { text, marks } = markTomlStringValues(config.text, new Set(["latest"]), reserved);
  try {
    const { tools: edited } = parse(text);
    if (scannerRecord(edited)) {
      for (const [index, tool] of tools.entries()) {
        const original = originals[index];
        const marked = toolVersions(edited[tool]).find(
          (value, slot): value is string =>
            original[slot] === "latest" && typeof value === "string" && marks.has(value),
        );
        const witness = marks.get(marked ?? "");
        if (witness) lines.set(tool, witness.line);
      }
    }
  } catch {
    // The original config was already parsed. Only the optional line proof can be lost here.
  }
  return lines;
}

interface MiseConfigHit {
  file: string;
  tool: string;
  line?: number;
  text: string;
  source: ConfigSnapshot;
}

function configHits(source: ConfigSnapshot, config: Config): MiseConfigHit[] {
  const tools = latestTools(config.tools);
  const values = latestValueLines(config, tools);
  return tools.map((tool) => ({
    file: source.file,
    tool,
    line: values.get(tool),
    text: config.text,
    source,
  }));
}

export function inspectMiseConfigs(
  cwd: string,
  env: NodeJS.ProcessEnv,
  home: string,
): { hits: MiseConfigHit[]; gap?: ScannerGap } {
  const project = [resolve(cwd, "mise.toml"), resolve(cwd, ".mise.toml")];
  const files = new Set([...project, resolve(globalMiseConfig(env, home))]);
  const hits: MiseConfigHit[] = [];
  const gaps: ScannerGap[] = [];
  let parsed = 0;
  for (const file of files) {
    const source = readConfig(file, project.includes(file) ? cwd : undefined);
    if (!source) continue;
    if ("status" in source) {
      gaps.push({ ...source, reason: miseConfigLabel(file, cwd, home) + " " + source.reason });
      continue;
    }
    const config = decodeConfig(source.bytes);
    if ("status" in config) {
      gaps.push({ ...config, reason: miseConfigLabel(file, cwd, home) + " " + config.reason });
      continue;
    }
    parsed++;
    hits.push(...configHits(source, config));
  }
  if (!gaps.length) return { hits };
  const status = gaps[0].status;
  return {
    hits,
    gap: {
      status: parsed > 0 || gaps.some((gap) => gap.status !== status) ? "partial" : status,
      reason: gaps.map((gap) => gap.reason).join("; "),
    },
  };
}
