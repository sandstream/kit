import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { reportedSourcePosition, type SourceEvidence } from "./reported-source-evidence.js";

/**
 * A `@sensitive` annotation in a `.env*` comment, borrowed from varlock's `.env.schema`
 * decorators (`@sensitive`, `@sensitive=false`).
 *
 * The client name check infers sensitivity from the identifier when there is no annotation.
 * The name check returns `not-client-exposed` for these three client credential names:
 *
 *     VITE_TWILIO_AUTH        no listed word ("AUTH" is not in SENSITIVE_WORD)
 *     VITE_OPENAI_SK          abbreviated
 *     NEXT_PUBLIC_DB_DSN      `_DSN` is in CONVENTIONALLY_PUBLIC (Sentry's public DSN), but a
 *                             database DSN carries a password
 *
 * Those are FALSE NEGATIVES in a security check — the direction that matters. The heuristic stays
 * as the floor for repos that annotate nothing; a declaration, where present, wins over it.
 */
const SENSITIVE_ANNOTATION = /@sensitive(?:\s*=\s*(true|false))?\b/i;

/**
 * Read a `@sensitive` annotation out of one comment or trailing comment.
 * `@sensitive` / `@sensitive=true` -> true, `@sensitive=false` -> false, absent -> undefined.
 * Pure.
 */
export function parseSensitiveAnnotation(text: string): boolean | undefined {
  const m = SENSITIVE_ANNOTATION.exec(text);
  if (!m) return undefined;
  return m[1] === undefined ? true : m[1].toLowerCase() === "true";
}

/**
 * Env var names declared anywhere in the repo's `.env*` files.
 *
 * `.env.example` counts: a placeholder named `VITE_STRIPE_SECRET_KEY` is a template telling the
 * next developer to put a secret somewhere the browser will read it. The name is the defect.
 */
export async function collectEnvNames(root: string): Promise<Map<string, string[]>> {
  const decls = await collectEnvDeclarations(root);
  return new Map([...decls].map(([name, d]) => [name, d.sources]));
}

/** One declared env var: where it was seen, and the author's `@sensitive` annotation if any. */
export interface EnvDeclaration {
  /** The `.env*` files that declare this name, in read order. */
  sources: string[];
  positions?: SourceEvidence[];
  /** The author's `@sensitive` annotation. `undefined` when they wrote none. */
  sensitive?: boolean;
}

interface ParsedEnvDeclarationLine {
  pending?: boolean;
  name?: string;
  sensitive?: boolean;
}

function parseEnvDeclarationLine(line: string, pending?: boolean): ParsedEnvDeclarationLine {
  const trimmed = line.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith("#")) {
    return { pending: parseSensitiveAnnotation(trimmed) ?? pending };
  }
  const eq = trimmed.indexOf("=");
  if (eq <= 0) return {};
  const name = trimmed
    .slice(0, eq)
    .replace(/^export\s+/, "")
    .trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return {};
  const hash = trimmed.indexOf("#", eq);
  const trailing = hash >= 0 ? parseSensitiveAnnotation(trimmed.slice(hash)) : undefined;
  return { name, sensitive: trailing ?? pending };
}

function collectDeclarationsFromText(
  byName: Map<string, EnvDeclaration>,
  file: string,
  text: string,
): void {
  let pending: boolean | undefined;
  for (const [index, line] of text.split("\n").entries()) {
    const parsed = parseEnvDeclarationLine(line, pending);
    pending = parsed.pending;
    if (!parsed.name) continue;
    const prev = byName.get(parsed.name);
    byName.set(parsed.name, {
      sources: [...(prev?.sources ?? []), file],
      positions: [
        ...(prev?.positions ?? []),
        reportedSourcePosition(file, index + 1, "client-exposed-secret-name"),
      ],
      sensitive: prev?.sensitive ?? parsed.sensitive,
    });
  }
}

async function readOptionalText(path: string): Promise<string | undefined> {
  try {
    return await readFile(path, "utf-8");
  } catch {
    return undefined;
  }
}

/**
 * Env var names declared anywhere in the repo's `.env*` files, with any `@sensitive` annotation.
 *
 * An annotation attaches to a var when it is written on the preceding comment line(s) or trailing
 * the declaration itself — both forms people actually use:
 *
 *     # @sensitive
 *     VITE_TWILIO_AUTH=
 *     VITE_OPENAI_SK=          # @sensitive
 *     NEXT_PUBLIC_MAP_STYLE=   # @sensitive=false
 *
 * Values are still never read: the trailing form is parsed from the comment, and the annotation is
 * a boolean, not content. The first annotation wins if a name is declared in several files, so a
 * later `.env.local` cannot silently downgrade one declared sensitive in `.env.example`.
 */
export async function collectEnvDeclarations(root: string): Promise<Map<string, EnvDeclaration>> {
  const byName = new Map<string, EnvDeclaration>();
  let entries: string[];
  try {
    entries = await readdir(root);
  } catch {
    return byName;
  }
  for (const file of entries.filter((f) => f === ".env" || f.startsWith(".env."))) {
    const text = await readOptionalText(join(root, file));
    if (text !== undefined) collectDeclarationsFromText(byName, file, text);
  }
  return byName;
}
