/**
 * Optional oxlint specific standards gate (TypeScript / JavaScript).
 *
 * Unlike eslint/tsc, oxlint is opt-in or project-detected: repos that do not configure or depend
 * on oxlint never receive a setup-gap warning. A repo that commits `.oxlintrc.json` / `oxlint.json`,
 * lists `oxlint` in `package.json`, installs `node_modules/.bin/oxlint`, or sets
 * `[standards.typescript] oxlint = true` runs `oxlint --format json .` under `kit standards`.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ExecResult } from "./utils/execFileNoThrow.js";
import type { LinterSpec, SpecificFinding } from "./check-standards-specific.js";

const OXLINT_CONFIG_FILES = [".oxlintrc.json", ".oxlintrc.jsonc", "oxlint.json"] as const;

function hasLocalOxlintBin(cwd: string): boolean {
  const bins = process.platform === "win32" ? ["oxlint.cmd", "oxlint.exe", "oxlint"] : ["oxlint"];
  return bins.some((name) => existsSync(join(cwd, "node_modules", ".bin", name)));
}

function hasOxlintDependency(cwd: string): boolean {
  const pkgPath = join(cwd, "package.json");
  if (!existsSync(pkgPath)) return false;
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf-8")) as Record<string, unknown>;
    for (const field of ["devDependencies", "dependencies"] as const) {
      const deps = pkg[field];
      if (deps && typeof deps === "object" && Object.hasOwn(deps, "oxlint")) return true;
    }
  } catch {
    return false;
  }
  return false;
}

function hasOxlintProjectSignal(cwd: string): boolean {
  if (OXLINT_CONFIG_FILES.some((name) => existsSync(join(cwd, name)))) return true;
  return hasLocalOxlintBin(cwd) || hasOxlintDependency(cwd);
}

/**
 * Decide whether the optional oxlint gate should run for a TypeScript/JS project.
 * Explicit config (`enabled.oxlint`) always wins; otherwise run only when the repo uses oxlint.
 */
export function shouldRunOxlint(cwd: string, enabled?: Record<string, boolean>): boolean {
  if (enabled?.oxlint === false) return false;
  if (enabled?.oxlint === true) return true;
  return hasOxlintProjectSignal(cwd);
}

function extractDiagnosticLine(diag: Record<string, unknown>): number | undefined {
  if (typeof diag.line === "number") return diag.line;
  const labels = Array.isArray(diag.labels) ? diag.labels : [];
  for (const raw of labels) {
    const label = (raw ?? {}) as Record<string, unknown>;
    const span = (label.span ?? {}) as Record<string, unknown>;
    if (typeof span.line === "number") return span.line;
  }
  return undefined;
}

function toFinding(raw: unknown): SpecificFinding | null {
  const diag = (raw ?? {}) as Record<string, unknown>;
  const file =
    typeof diag.filename === "string"
      ? diag.filename
      : typeof diag.file === "string"
        ? diag.file
        : undefined;
  if (!file) return null;
  const rule =
    typeof diag.code === "string"
      ? diag.code
      : typeof diag.rule === "string"
        ? diag.rule
        : undefined;
  return {
    file,
    line: extractDiagnosticLine(diag),
    rule,
    message: typeof diag.message === "string" ? diag.message : undefined,
  };
}

/** Parse `oxlint --format json` output (`{ diagnostics: [...] }` or diagnostic array). */
export function parseOxlintJson(res: ExecResult): SpecificFinding[] {
  let data: unknown;
  try {
    data = JSON.parse(res.stdout);
  } catch {
    return [];
  }
  const items = Array.isArray(data)
    ? data
    : data &&
        typeof data === "object" &&
        Array.isArray((data as Record<string, unknown>).diagnostics)
      ? ((data as Record<string, unknown>).diagnostics as unknown[])
      : [];
  const out: SpecificFinding[] = [];
  for (const item of items) {
    const finding = toFinding(item);
    if (finding) out.push(finding);
  }
  return out;
}

export const OXLINT_SPEC: LinterSpec = {
  id: "oxlint",
  label: "oxlint",
  bin: "oxlint",
  args: ["--format", "json", "."],
  parse: parseOxlintJson,
  timeout: 60_000,
  maxBuffer: 64 * 1024 * 1024,
};
