/**
 * How strict a project asks its type checker to be, read from its own config files.
 *
 * `tsc --noEmit` and `mypy .` run at whatever strictness the project set (src/check-standards-specific.ts),
 * so switching `strict` off turns their findings into a pass and no row said so (kit-research
 * `review-loop-scope-creep-vs-kit`, follow-up 2026-12-14: 2 tsc and 4 mypy findings became a pass).
 * This module reads the settings, never runs a checker:
 *
 *   TypeScript  `tsconfig.json` `compilerOptions.strict`, and `noImplicitAny` / `strictNullChecks`
 *               (each defaults to `strict`); `extends` is followed up to MAX_EXTENDS files inside
 *               the repository, JSONC comments and trailing commas allowed.
 *   mypy        the first of `mypy.ini`, `.mypy.ini`, `pyproject.toml` `[tool.mypy]`, `setup.cfg`
 *               `[mypy]` (mypy's own order): `strict`, else `disallow_untyped_defs`.
 *   pyright     `pyrightconfig.json`, else `pyproject.toml` `[tool.pyright]`: `typeCheckingMode`.
 *
 * Every reader takes a `read(relPath)` function (a `/`-separated path from the repository root,
 * returning the text or undefined), so the same code reads the working tree or a git revision.
 * Pure apart from that function. TOML through smol-toml, which kit already depends on (ADR-0002).
 */
import { readFileSync } from "node:fs";
import { join, posix } from "node:path";
import { parse as parseToml } from "smol-toml";

import type { StandardsCheckResult } from "./check-standards.js";
import { stripJsonc } from "./vscode-tasks.js";

/** Reads a repository file by its `/`-separated path from the root; undefined when absent. */
export type ReadRepoFile = (rel: string) => string | undefined;

/** One setting that is not strict: where it was read and what it holds. */
export interface StrictnessGap {
  setting: string;
  /** "unset" when no file in the chain sets it (and nothing implies it). */
  value: string;
}

export interface Strictness {
  /** The config file the verdict is about (the one a person edits). */
  file: string;
  strict: boolean;
  /** The settings that keep it from strict; empty when strict. */
  gaps: StrictnessGap[];
  /** Why the verdict could not be reached, e.g. an `extends` outside the repository. */
  unknown?: string;
  /** Each setting read, true when it is on (for pyright, `typeCheckingMode` is true when "strict"). */
  flags: Record<string, boolean>;
}

/** The most tsconfig files read for one verdict (the file plus two levels of `extends`). */
const MAX_EXTENDS = 3;

const record = (v: unknown): Record<string, unknown> | undefined =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

function parseJsoncObject(text: string | undefined): Record<string, unknown> | undefined {
  if (text === undefined) return undefined;
  try {
    return record(JSON.parse(stripJsonc(text)));
  } catch {
    return undefined;
  }
}

/** A tsconfig `extends` entry as a repository path, or null when it names a package outside it. */
export function extendsPath(from: string, spec: string): string | null {
  if (posix.isAbsolute(spec) || /^[A-Za-z]:[\\/]/.test(spec)) return null;
  const relative = spec.startsWith("./") || spec.startsWith("../");
  const base = relative ? posix.join(posix.dirname(from), spec) : posix.join("node_modules", spec);
  const withExt = base.endsWith(".json") ? base : `${base}.json`;
  const norm = posix.normalize(withExt);
  return norm.startsWith("../") || posix.isAbsolute(norm) ? null : norm;
}

interface TsChain {
  options: Record<string, unknown>;
  unknown?: string;
}

/** compilerOptions merged along the `extends` chain, the child's values over its parents'. */
function tsOptions(read: ReadRepoFile, file: string, depth: number): TsChain {
  const json = parseJsoncObject(read(file));
  if (!json) return { options: {}, unknown: `${file} could not be read as JSON` };
  const own = record(json.compilerOptions) ?? {};
  const specs = typeof json.extends === "string" ? [json.extends] : json.extends;
  let merged: Record<string, unknown> = {};
  let unknown: string | undefined;
  for (const spec of Array.isArray(specs) ? specs : []) {
    if (typeof spec !== "string") continue;
    const target = extendsPath(file, spec);
    if (!target || read(target) === undefined || depth + 1 >= MAX_EXTENDS) {
      unknown ??= `extends "${spec}", which kit did not read`;
      continue;
    }
    const parent = tsOptions(read, target, depth + 1);
    merged = { ...merged, ...parent.options };
    unknown ??= parent.unknown;
  }
  return { options: { ...merged, ...own }, unknown };
}

const TS_FLAGS = ["noImplicitAny", "strictNullChecks"] as const;

/** The TypeScript verdict for one tsconfig file, or null when it does not exist. */
export function tsStrictness(read: ReadRepoFile, file = "tsconfig.json"): Strictness | null {
  if (read(file) === undefined) return null;
  const { options, unknown } = tsOptions(read, file, 0);
  const strict = options.strict;
  const flags: Record<string, boolean> = { strict: strict === true };
  const gaps: StrictnessGap[] = [];
  for (const name of TS_FLAGS) {
    const own = options[name];
    const on = typeof own === "boolean" ? own : strict === true;
    flags[name] = on;
    if (!on) gaps.push({ setting: name, value: own === false ? "false" : "unset" });
  }
  if (gaps.length > 0 && strict !== true) {
    gaps.unshift({ setting: "strict", value: strict === false ? "false" : "unset" });
  }
  const settled = gaps.length === 0 || strict === false || !unknown;
  return { file, strict: gaps.length === 0, gaps, flags, ...(settled ? {} : { unknown }) };
}

/** The `[section]` of an INI text as lowercase keys, or undefined when the section is absent. */
export function iniSection(text: string, section: string): Record<string, string> | undefined {
  let current: string | undefined;
  let found: Record<string, string> | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const head = /^\[([^\]]+)\]$/.exec(line);
    if (head) {
      current = head[1].trim();
      if (current === section) found ??= {};
      continue;
    }
    const kv = /^([^=:]+)[=:](.*)$/.exec(line);
    if (current === section && kv && found) found[kv[1].trim().toLowerCase()] = kv[2].trim();
  }
  return found;
}

const truthy = (v: unknown): boolean | undefined => {
  if (typeof v === "boolean") return v;
  if (typeof v !== "string") return undefined;
  const s = v.toLowerCase();
  if (["true", "1", "yes", "on"].includes(s)) return true;
  if (["false", "0", "no", "off"].includes(s)) return false;
  return undefined;
};

function tomlTool(read: ReadRepoFile, file: string, tool: string) {
  const text = read(file);
  if (text === undefined) return undefined;
  try {
    return record(record(record(parseToml(text))?.tool)?.[tool]);
  } catch {
    return undefined;
  }
}

/** mypy's settings from the file mypy itself would read first, with that file's path. */
function mypySettings(
  read: ReadRepoFile,
  dir: string,
): { file: string; settings: Record<string, unknown> } | null {
  const at = (name: string) => (dir ? `${dir}/${name}` : name);
  for (const name of ["mypy.ini", ".mypy.ini"]) {
    const text = read(at(name));
    const section = text === undefined ? undefined : iniSection(text, "mypy");
    if (section) return { file: at(name), settings: section };
  }
  const fromToml = tomlTool(read, at("pyproject.toml"), "mypy");
  if (fromToml) return { file: at("pyproject.toml"), settings: fromToml };
  const cfg = read(at("setup.cfg"));
  const section = cfg === undefined ? undefined : iniSection(cfg, "mypy");
  return section ? { file: at("setup.cfg"), settings: section } : null;
}

/** The mypy verdict for the config in `dir` ("" for the root), or null when no file configures mypy. */
export function mypyStrictness(read: ReadRepoFile, dir = ""): Strictness | null {
  const found = mypySettings(read, dir);
  if (!found) return null;
  const strict = truthy(found.settings.strict);
  const untyped = truthy(found.settings.disallow_untyped_defs);
  const flags = { strict: strict === true, disallow_untyped_defs: untyped === true };
  if (strict === true || untyped === true)
    return { file: found.file, strict: true, gaps: [], flags };
  const show = (v: boolean | undefined) => (v === false ? "false" : "unset");
  return {
    file: found.file,
    strict: false,
    gaps: [
      { setting: "strict", value: show(strict) },
      { setting: "disallow_untyped_defs", value: show(untyped) },
    ],
    flags,
  };
}

/** The pyright verdict for the config in `dir`, or null when neither pyright file exists. */
export function pyrightStrictness(read: ReadRepoFile, dir = ""): Strictness | null {
  const at = (name: string) => (dir ? `${dir}/${name}` : name);
  const json = parseJsoncObject(read(at("pyrightconfig.json")));
  const toml = json ? undefined : tomlTool(read, at("pyproject.toml"), "pyright");
  const settings = json ?? toml;
  if (!settings) return null;
  const file = json ? at("pyrightconfig.json") : at("pyproject.toml");
  const mode = typeof settings.typeCheckingMode === "string" ? settings.typeCheckingMode : "unset";
  const strict = mode === "strict";
  const gaps = strict ? [] : [{ setting: "typeCheckingMode", value: mode }];
  return { file, strict, gaps, flags: { typeCheckingMode: strict } };
}

/** A ReadRepoFile over the working tree at `cwd`. */
function readFromTree(cwd: string): ReadRepoFile {
  return (rel) => {
    try {
      return readFileSync(join(cwd, ...rel.split("/")), "utf8");
    } catch {
      return undefined;
    }
  };
}

const ROW = (language: string) => `${language}: type strictness`;

/** One row from the verdicts found (at least one): pass when any is strict, else warn. */
function strictnessRow(language: string, found: Strictness[]): StandardsCheckResult {
  const base = { category: "standards", dimension: "specific", name: ROW(language) } as const;
  const strict = found.find((s) => s.strict);
  if (strict) {
    const how = Object.entries(strict.flags)
      .filter(([, on]) => on)
      .map(([name]) => name)
      .join(", ");
    return { ...base, status: "pass", detail: `${strict.file}: ${how}` };
  }
  const settled = found.filter((s) => !s.unknown);
  if (settled.length === 0) {
    return {
      ...base,
      status: "skip",
      detail: found.map((s) => `${s.file}: ${s.unknown}`).join("; "),
    };
  }
  const explicit = settled.some((s) => s.gaps.some((g) => g.value !== "unset"));
  return {
    ...base,
    status: "warn",
    severity: explicit ? "medium" : "low",
    detail: `type checking is not strict, so the checker passes code strict mode would flag`,
    files: settled.map(
      (s) => `${s.file}: ${s.gaps.map((g) => `${g.setting} = ${g.value}`).join(", ")}`,
    ),
  };
}

/**
 * The type-strictness row for `language` (typescript or python) at `cwd`, or null for another
 * language or when there is no such project (no root `tsconfig.json`; no Python config or manifest). It warns and never fails, `--enforce` included: a project that chose non-strict types
 * is a person's decision; a branch that loosens them is what `kit scope` flags.
 */
export function checkTypeStrictness(cwd: string, language: string): StandardsCheckResult | null {
  const read = readFromTree(cwd);
  if (language === "typescript") {
    const ts = tsStrictness(read);
    return ts ? strictnessRow(language, [ts]) : null;
  }
  if (language === "python") {
    const found = [mypyStrictness(read), pyrightStrictness(read)].filter(
      (s): s is Strictness => s !== null,
    );
    if (found.length > 0) return strictnessRow(language, found);
    const project = ["pyproject.toml", "setup.py", "setup.cfg"].some((f) => read(f) !== undefined);
    return project
      ? {
          category: "standards",
          dimension: "specific",
          name: ROW(language),
          status: "warn",
          severity: "low",
          detail:
            "no mypy or pyright config (mypy.ini, .mypy.ini, pyproject.toml, setup.cfg, pyrightconfig.json): mypy runs with its defaults, which are not strict",
        }
      : null;
  }
  return null;
}
