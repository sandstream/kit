import { createHash } from "node:crypto";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { parse } from "smol-toml";
import type { kitConfig, SecretKeyConfig } from "./config.js";

export interface DeclaredSecretSource {
  name: string;
  file?: string;
  line?: number;
}

type SecretKeys = Record<string, SecretKeyConfig>;
type Declaration = { value: SecretKeyConfig; digest: string | undefined };
type Snapshot = {
  file: string;
  keys: SecretKeys;
  declarations: Map<string, Declaration>;
  lines: () => Map<string, number | null>;
};
type Candidate = { name: string; line: number };
type SourceInput = {
  path: string;
  content: string;
  raw: Record<string, unknown>;
  sourceEnvironment?: string;
};

const snapshots = new WeakMap<kitConfig, Snapshot>();

function valueDigest(value: SecretKeyConfig): string | undefined {
  try {
    return createHash("sha256").update(JSON.stringify(value)).digest("hex");
  } catch {
    return undefined;
  }
}

function tableAt(value: unknown, path: readonly string[]): Record<string, unknown> | undefined {
  for (const key of path) {
    if (!isTable(value) || !Object.hasOwn(value, key)) return undefined;
    value = value[key];
  }
  return isTable(value) ? value : undefined;
}

function isTable(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const KEY_TOKEN = String.raw`(?:[A-Za-z0-9_-]+|"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*')`;
const DEFINITION = new RegExp(
  "^\\uFEFF?[ \\t]*(?:\\[[ \\t]*)?(?:" +
    KEY_TOKEN +
    "[ \\t]*\\.[ \\t]*)*(" +
    KEY_TOKEN +
    ")(?=[ \\t]*(?:=|\\]))",
  "d",
);
const INLINE_KEY = new RegExp("[{,][ \\t]*(" + KEY_TOKEN + ")(?=[ \\t]*=)", "dg");

function keyName(token: string): string | undefined {
  try {
    return Object.keys(parse(token + " = 0"))[0];
  } catch {
    return undefined;
  }
}

function markDefinitions(
  input: string,
  line: number,
  original: Record<string, unknown>,
  candidates: Map<string, Candidate>,
): string {
  const tokens = [DEFINITION.exec(input), ...input.matchAll(INLINE_KEY)].reverse();
  const fragments: string[] = [];
  let boundary = input.length;
  for (const token of tokens) {
    const range = token?.indices?.[1];
    if (!token || !range || range[1] > boundary) continue;
    const name = keyName(token[1]);
    if (name === undefined || !Object.hasOwn(original, name)) continue;
    const marker = "__kit_source_line_" + line + "_" + range[0];
    if (Object.hasOwn(original, marker)) continue;
    candidates.set(marker, { name, line });
    fragments.push(input.slice(range[1], boundary), marker);
    boundary = range[0];
  }
  return input.slice(0, boundary) + fragments.reverse().join("");
}

/** Let the TOML parser prove each candidate belongs to the active declaration table. */
function declarationLines(source: SourceInput, tablePath: string[]): Map<string, number | null> {
  const positions = new Map<string, number | null>();
  const original = tableAt(source.raw, tablePath);
  if (!original) return positions;

  const candidates = new Map<string, Candidate>();
  const edited = source.content
    .split("\n")
    .map((line, index) => markDefinitions(line, index + 1, original, candidates));
  if (!candidates.size) return positions;

  let witnessed: Record<string, unknown> | undefined;
  try {
    witnessed = tableAt(parse(edited.join("\n")), tablePath);
  } catch {
    return positions;
  }
  if (!witnessed) return positions;
  for (const [marker, { name, line }] of candidates) {
    if (Object.hasOwn(witnessed, name) || !Object.hasOwn(witnessed, marker)) continue;
    if (isDeepStrictEqual(original[name], witnessed[marker])) {
      positions.set(name, positions.has(name) ? null : line);
    }
  }
  return positions;
}

function lazyPositions(input: SourceInput): Snapshot["lines"] {
  let pending: SourceInput | undefined = input;
  let lines: Map<string, number | null>;
  return () => {
    if (pending) {
      const table =
        pending.sourceEnvironment === undefined ? [] : ["env", pending.sourceEnvironment];
      lines = declarationLines(pending, [...table, "secrets", "keys"]);
      pending = undefined;
    }
    return lines;
  };
}

/** Bind positions to the validated object and declarations produced from these bytes. */
export function bindConfigSecretSources(config: kitConfig, source: SourceInput): kitConfig {
  const keys = config.secrets?.keys;
  if (!keys || Object.keys(keys).length === 0) return config;
  const declarations = new Map(
    Object.entries(keys).map(([name, value]) => [name, { value, digest: valueDigest(value) }]),
  );
  snapshots.set(config, {
    file: resolve(source.path),
    keys,
    declarations,
    lines: lazyPositions(source),
  });
  return config;
}

function scopedSnapshot(config: kitConfig, root: string) {
  const snapshot = snapshots.get(config);
  if (!snapshot || snapshot.keys !== config.secrets?.keys) return undefined;
  const below = relative(root, snapshot.file);
  if (isAbsolute(below) || below === ".." || below.startsWith(".." + sep)) return undefined;
  return { ...snapshot, file: below.split(sep).join("/") };
}

/** Use the loaded file as a project-root label, including when a named child is checked. */
export function declaredSecretSources(
  config: kitConfig | null,
  root: string,
): DeclaredSecretSource[] {
  if (!config) return [];
  const snapshot = scopedSnapshot(config, root);
  return Object.entries(config.secrets?.keys ?? {}).map(([name, value]) => {
    const entry = snapshot?.declarations.get(name);
    if (!snapshot || entry?.value !== value || !entry.digest || entry.digest !== valueDigest(value))
      return { name };
    return { name, file: snapshot.file, line: snapshot.lines().get(name) ?? undefined };
  });
}
