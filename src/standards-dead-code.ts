/**
 * Dead code as a per-language linter row: knip (TypeScript/JavaScript) and vulture (Python).
 *
 * Both are declared next to eslint/tsc and ruff/mypy in `check-standards-specific.ts` and run the
 * same way: resolved from the project's `node_modules/.bin`, mise or PATH, never installed or
 * downloaded. They differ in one thing: both need a project config to be quiet (knip's entry files,
 * vulture's whitelist), so they are OPTIONAL by default:
 *
 * - absent from `[standards.<lang>]`: run when installed; a missing tool is a visible "not checked"
 *   skip row, and findings warn, so `--enforce` fails on neither;
 * - `knip = true` / `vulture = true`: required, like eslint: a missing tool is a setup gap and new
 *   findings fail under `--enforce`;
 * - `knip = false` / `vulture = false`: not run.
 *
 * The parsers are pure and read the tools' documented output formats; no tool is needed to test them.
 */
import type { ExecResult } from "./utils/execFileNoThrow.js";
import type { StandardsCheckResult } from "./check-standards.js";

/** The same shape as `SpecificFinding` in check-standards-specific.ts (kept apart: no import cycle). */
export interface DeadCodeFinding {
  file: string;
  line?: number;
  rule?: string;
  message?: string;
}

/** vulture's own scale: 60% for unused functions, classes, variables, attributes; 90% imports; 100% unreachable. */
export const VULTURE_MIN_CONFIDENCE = 60;

/** The linter ids that are optional unless `[standards.<lang>]` sets them to `true`. */
const OPTIONAL_LINTERS: ReadonlySet<string> = new Set(["knip", "vulture"]);

/** True when `id` is an optional linter the project has not made required. */
export function isOptionalLinter(
  id: string,
  enabled: Record<string, boolean> | undefined,
): boolean {
  return OPTIONAL_LINTERS.has(id) && enabled?.[id] !== true;
}

/** The row for an optional linter that produced no report: not checked, and never a failure. */
export function notCheckedRow(
  language: string,
  spec: { id: string; label: string },
  issue?: string,
): StandardsCheckResult {
  const why = issue ?? `${spec.id} is not installed`;
  return {
    category: "standards",
    dimension: "specific",
    name: `${language}: ${spec.label}`,
    status: "skip",
    detail: `not checked: ${why}. Optional, so --enforce does not fail it; set \`${spec.id} = true\` under [standards.${language}] to require it`,
  };
}

/** The note an optional linter's findings row carries: why `--enforce` does not fail it. */
export function optionalNote(language: string, id: string): string {
  return `; optional, so --enforce does not fail them: set \`${id} = true\` under [standards.${language}] to require it`;
}

// ── knip `--reporter json` ──────────────────────────────────────────────────────

/** knip's issue keys that are dead code, and how a finding of each kind reads. */
const KNIP_KINDS: Record<string, string> = {
  dependencies: "unused dependency",
  devDependencies: "unused devDependency",
  optionalPeerDependencies: "unused optional peer dependency",
  exports: "unused export",
  nsExports: "unused export in namespace",
  types: "unused exported type",
  nsTypes: "unused exported type in namespace",
  enumMembers: "unused enum member",
  classMembers: "unused class member",
};

interface KnipItem {
  name: string;
  line?: number;
}

/** One entry of an issue list: `{ name, line, col, pos }`, or a bare name in older reports. */
function knipItem(value: unknown, parent: string | undefined): KnipItem[] {
  const prefix = parent ? `${parent}.` : "";
  if (typeof value === "string") return [{ name: `${prefix}${value}` }];
  const v = (value ?? {}) as Record<string, unknown>;
  if (typeof v.name !== "string") return [];
  return [{ name: `${prefix}${v.name}`, line: typeof v.line === "number" ? v.line : undefined }];
}

/** A list (`exports: [...]`) or a map by parent (`enumMembers: { MyEnum: [...] }`). */
function knipItems(value: unknown): KnipItem[] {
  if (Array.isArray(value)) return value.flatMap((v) => knipItem(v, undefined));
  if (!value || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([parent, list]) =>
    Array.isArray(list) ? list.flatMap((v) => knipItem(v, parent)) : [],
  );
}

const unusedFile = (file: string): DeadCodeFinding => ({
  file,
  rule: "files",
  message: "unused file",
});

/** An issue's own `files` entry marks the file itself unused (a non-empty list, or `true`). */
const issueMarksFileUnused = (files: unknown): boolean =>
  files === true || (Array.isArray(files) && files.length > 0);

function knipIssueFindings(issue: Record<string, unknown>): DeadCodeFinding[] {
  const file = typeof issue.file === "string" ? issue.file : undefined;
  if (!file) return [];
  const out: DeadCodeFinding[] = issueMarksFileUnused(issue.files) ? [unusedFile(file)] : [];
  for (const [kind, label] of Object.entries(KNIP_KINDS)) {
    for (const item of knipItems(issue[kind])) {
      out.push({
        file,
        line: item.line,
        rule: `${kind}:${item.name}`,
        message: `${label} ${item.name}`,
      });
    }
  }
  return out;
}

/**
 * knip `--reporter json`: `{ files: ["src/unused.ts"], issues: [{ file, dependencies, exports,
 * types, enumMembers: { Enum: [...] }, classMembers: { Class: [...] }, … }] }`. Unused files,
 * dependencies, exports, types and members become findings; unlisted or unresolved imports are not
 * dead code and are left to eslint/tsc.
 */
export function parseKnipJson(res: ExecResult): DeadCodeFinding[] {
  let data: unknown;
  try {
    data = JSON.parse(res.stdout);
  } catch {
    return [];
  }
  const root = (data ?? {}) as Record<string, unknown>;
  const topFiles = Array.isArray(root.files) ? root.files : [];
  const out: DeadCodeFinding[] = topFiles
    .filter((f): f is string => typeof f === "string")
    .map(unusedFile);
  const issues = Array.isArray(root.issues) ? root.issues : [];
  for (const issue of issues)
    out.push(...knipIssueFindings((issue ?? {}) as Record<string, unknown>));
  const seen = new Set<string>();
  return out.filter((f) => {
    const key = `${f.file}#${f.rule}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** knip, declared in check-standards-specific.ts's registry for typescript. */
export const KNIP_SPEC = {
  id: "knip",
  label: "knip (dead code)",
  bin: "knip",
  args: ["--reporter", "json", "--no-progress"],
  parse: parseKnipJson,
  timeout: 120_000,
  maxBuffer: 64 * 1024 * 1024,
};

// ── vulture ─────────────────────────────────────────────────────────────────────

const VULTURE_LINE = /^(.+?\.pyi?):(\d+):\s+(.+?)\s+\((\d+)% confidence(?:,\s*\d+\s+lines?)?\)$/;

/** "unused function 'unused_helper'" → "unused-function:unused_helper"; no quoted name → the kind. */
function vultureRule(message: string): string {
  const named = /^(.+?)\s+'([^']+)'$/.exec(message);
  const kind = (named ? named[1] : message).toLowerCase().replace(/[^a-z]+/g, "-");
  return named ? `${kind}:${named[2]}` : kind;
}

/** vulture (stdout): `path:line: unused function 'name' (60% confidence[, N lines])`. */
export function parseVultureOutput(res: ExecResult): DeadCodeFinding[] {
  const out: DeadCodeFinding[] = [];
  for (const line of res.stdout.split("\n")) {
    const m = VULTURE_LINE.exec(line.trim());
    if (!m) continue;
    out.push({
      file: m[1],
      line: Number(m[2]),
      rule: vultureRule(m[3]),
      message: `${m[3]} (${m[4]}% confidence)`,
    });
  }
  return out;
}

/** vulture, declared in check-standards-specific.ts's registry for python. */
export const VULTURE_SPEC = {
  id: "vulture",
  label: "vulture (dead code)",
  bin: "vulture",
  args: [
    ".",
    "--min-confidence",
    String(VULTURE_MIN_CONFIDENCE),
    "--exclude",
    ".venv,venv,node_modules,.kit,.tox,site-packages",
  ],
  parse: parseVultureOutput,
  timeout: 120_000,
  maxBuffer: 32 * 1024 * 1024,
};
