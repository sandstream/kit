import { isDeepStrictEqual } from "node:util";
import { parse } from "smol-toml";

type Candidate = { name: string; line: number };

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
export function tomlDeclarationLines(
  content: string,
  raw: Record<string, unknown>,
  tablePath: readonly string[],
): Map<string, number | null> {
  const positions = new Map<string, number | null>();
  const original = tableAt(raw, tablePath);
  if (!original) return positions;

  const candidates = new Map<string, Candidate>();
  const edited = content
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
