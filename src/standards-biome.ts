/**
 * Biome as a TypeScript linter/formatter in the specific gate, and which of eslint and biome a
 * project configures.
 *
 * kit ran eslint in every TypeScript project. In a project linted with biome (a `biome.json`, no
 * eslint config) that row was a setup gap at best ("eslint not installed", or eslint exiting 2 for
 * want of a config), and biome itself never ran. The rule here is "run what the project
 * configures":
 *
 * - biome is configured when `biome.json` / `biome.jsonc` exists or `@biomejs/biome` is a
 *   dependency in `package.json`;
 * - eslint is configured when an eslint config file exists or `package.json` has `eslintConfig`;
 * - biome runs when it is configured; eslint runs when it is configured, or when biome is not
 *   (a project with neither keeps today's eslint row, an honest setup gap). Both configured: both.
 *
 * The parser is pure and reads biome's documented `--reporter=json` output; no biome is needed to
 * test it.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ExecResult } from "./utils/execFileNoThrow.js";

/** The same shape as `SpecificFinding` in check-standards-specific.ts (kept apart: no import cycle). */
export interface BiomeFinding {
  file: string;
  line?: number;
  rule?: string;
  message?: string;
}

const BIOME_CONFIGS = ["biome.json", "biome.jsonc"];
const ESLINT_CONFIGS = [
  "eslint.config.js",
  "eslint.config.mjs",
  "eslint.config.cjs",
  "eslint.config.ts",
  "eslint.config.mts",
  "eslint.config.cts",
  ".eslintrc",
  ".eslintrc.js",
  ".eslintrc.cjs",
  ".eslintrc.json",
  ".eslintrc.yaml",
  ".eslintrc.yml",
];

/** `package.json` as an object, or {} when it is absent or not JSON. */
function readPackageJson(cwd: string): Record<string, unknown> {
  try {
    const data: unknown = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8"));
    return data && typeof data === "object" ? (data as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

const declares = (section: unknown, name: string): boolean =>
  !!section && typeof section === "object" && name in section;

/** True when the project configures biome: a biome config file, or `@biomejs/biome` as a dependency. */
export function hasBiome(cwd: string): boolean {
  if (BIOME_CONFIGS.some((f) => existsSync(join(cwd, f)))) return true;
  const pkg = readPackageJson(cwd);
  return (
    declares(pkg.devDependencies, "@biomejs/biome") || declares(pkg.dependencies, "@biomejs/biome")
  );
}

/** True when the project configures eslint: a config file, or `eslintConfig` in `package.json`. */
export function hasEslintConfig(cwd: string): boolean {
  if (ESLINT_CONFIGS.some((f) => existsSync(join(cwd, f)))) return true;
  return "eslintConfig" in readPackageJson(cwd);
}

/** eslint runs unless the project configures biome and no eslint. */
export function eslintApplies(cwd: string): boolean {
  return hasEslintConfig(cwd) || !hasBiome(cwd);
}

// ── biome `--reporter=json` ─────────────────────────────────────────────────────

const REPORTED = new Set(["fatal", "error", "warning"]);

/** `location.path` is `{ file }` in biome 1.x reports and a plain string in later ones. */
function biomePath(location: Record<string, unknown>): string | undefined {
  const path = location.path;
  if (typeof path === "string") return path;
  const file = (path ?? {}) as Record<string, unknown>;
  return typeof file.file === "string" ? file.file : undefined;
}

/** The 1-based line: `start.line` when given, else counted from `span[0]` in `sourceCode`. */
function biomeLine(location: Record<string, unknown>): number | undefined {
  const start = (location.start ?? {}) as Record<string, unknown>;
  if (typeof start.line === "number") return start.line;
  const span = location.span;
  const source = location.sourceCode;
  if (!Array.isArray(span) || typeof span[0] !== "number" || typeof source !== "string") {
    return undefined;
  }
  return source.slice(0, span[0]).split("\n").length;
}

function biomeFinding(value: unknown): BiomeFinding | undefined {
  const d = (value ?? {}) as Record<string, unknown>;
  if (typeof d.severity === "string" && !REPORTED.has(d.severity)) return undefined;
  const location = (d.location ?? {}) as Record<string, unknown>;
  const file = biomePath(location);
  if (!file) return undefined;
  return {
    file,
    line: biomeLine(location),
    rule: typeof d.category === "string" ? d.category : undefined,
    message: typeof d.description === "string" ? d.description : undefined,
  };
}

/** The report object; a line biome prints around it (an "unstable reporter" notice) is skipped. */
function biomeReport(stdout: string): Record<string, unknown> {
  for (const text of [stdout, stdout.slice(stdout.indexOf("{"), stdout.lastIndexOf("}") + 1)]) {
    try {
      const data: unknown = JSON.parse(text);
      if (data && typeof data === "object") return data as Record<string, unknown>;
    } catch {
      // try the next candidate
    }
  }
  return {};
}

/**
 * biome `check --reporter=json`: `{ summary, diagnostics: [{ category: "lint/suspicious/noDebugger",
 * severity, description, location: { path: { file }, span: [start, end], sourceCode } }], command }`.
 * Errors and warnings become findings (formatting differences have the category `format`);
 * information and hints do not.
 */
export function parseBiomeJson(res: ExecResult): BiomeFinding[] {
  const root = biomeReport(res.stdout);
  const diagnostics = Array.isArray(root.diagnostics) ? root.diagnostics : [];
  return diagnostics.map(biomeFinding).filter((f): f is BiomeFinding => f !== undefined);
}

/** biome, declared in check-standards-specific.ts's registry for typescript next to eslint. */
export const BIOME_SPEC = {
  id: "biome",
  label: "biome check",
  bin: "biome",
  // biome prints 20 diagnostics by default; 200 stays inside the cap older releases enforced (read
  // from its CLI docs, not run: biome is not installed where this was written).
  args: ["check", "--reporter=json", "--max-diagnostics=200", "."],
  parse: parseBiomeJson,
  timeout: 120_000,
  maxBuffer: 64 * 1024 * 1024,
  when: hasBiome,
};
