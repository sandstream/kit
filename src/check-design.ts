/**
 * Design / a11y / structural enforcement.
 *
 * Built-in checks (zero extra deps):
 *   - Static a11y: scans .tsx/.jsx for common omissions
 *       <img> without alt
 *       <button> with no text/aria-label
 *       <a> without text/aria-label or href
 *       form inputs without an associated <label>/aria-labelledby
 *   - Design-token consistency: flags hex colors / px values that
 *     bypass the design-tokens module (configurable token glob).
 *   - File-naming convention: optional regex per directory.
 *
 * Heavy checks (axe-core, Percy) are delegated to external tools via
 * the plugin contract — see docs/PLUGIN_CHECKS.md.
 */

import { readFile, access } from "node:fs/promises";
import { resolve, relative } from "node:path";
import { attributeText, hasAttribute, hasSpread, openTags, type OpenTag } from "./design-tags.js";
import { walkSourceFiles } from "./source-walk.js";
import { workspaceSourceDirs } from "./workspaces.js";

export interface DesignCheckResult {
  category: "design";
  name: string;
  status: "pass" | "fail" | "warn" | "skip";
  detail: string;
  files?: string[];
  severity?: "high" | "medium" | "low";
}

async function pathExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Component-source files under `root` filtered to `exts`. Wraps the shared
 * walker, preserving this check's original skip set and its (intentional)
 * inclusion of `*.test.tsx` so a11y/token scans still cover test fixtures.
 */
function walkSources(root: string, exts: string[]): string[] {
  return walkSourceFiles(root, {
    exts,
    includeTests: true,
    skipDirs: ["node_modules", "dist", ".next"],
  });
}

/**
 * Blank out comment interiors — slash-star block comments (which also covers
 * the JSX-wrapped form), HTML comments (`<!-- … -->`, astro/vue templates),
 * and `//` line comments (SCSS/TS) — while preserving every newline so finding
 * line numbers stay stable. Markup mentioned in a comment or docstring is
 * documentation, not rendered UI, and must not trip the a11y/token scanners
 * (real case: a commented `<input type="datetime-local">` example flagged as
 * an unlabeled input).
 *
 * Deterministic heuristic, not a parser: `//` preceded by `:` is kept so
 * `https://…` URLs survive, and comment markers inside string literals are
 * treated as comments — an accepted precision trade-off for a zero-dependency
 * line scanner.
 */
export function stripComments(source: string): string {
  const blank = (s: string) => s.replace(/[^\n]/g, " ");
  return source
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .replace(/\x3c!--[\s\S]*?-->/g, blank) // \x3c is "<": Semgrep parser
    .replace(/(^|[^:])\/\/[^\n]*/g, (m, keep: string) => keep + " ".repeat(m.length - keep.length));
}

interface A11yFinding {
  file: string;
  line: number;
  rule: string;
  snippet: string;
}

interface A11yRule {
  id: string;
  tag: string;
  broken: (tag: OpenTag, source: string) => boolean;
}

const isLabelled = (tag: OpenTag): boolean =>
  hasAttribute(tag, "aria-label") || hasAttribute(tag, "aria-labelledby");

/** A `<label>` around the field, or one in the same file that names the field's id. */
function hasLabelElement(tag: OpenTag, source: string): boolean {
  const before = source.slice(0, tag.start);
  if (before.lastIndexOf("<label") > before.lastIndexOf("</label")) return true;
  const id = attributeText(tag, "id");
  return (
    id !== null &&
    openTags(source, ["label"]).some((l) =>
      [attributeText(l, "htmlFor"), attributeText(l, "for")].includes(id),
    )
  );
}

const A11Y_RULES: A11yRule[] = [
  { id: "img-alt", tag: "img", broken: (tag) => !hasAttribute(tag, "alt") },
  {
    id: "button-empty",
    tag: "button",
    broken: (tag, source) =>
      !isLabelled(tag) && (tag.selfClosing || /^\s*<\/button\s*>/.test(source.slice(tag.end))),
  },
  { id: "anchor-no-href", tag: "a", broken: (tag) => !hasAttribute(tag, "href") },
  {
    id: "input-no-label",
    tag: "input",
    broken: (tag, source) =>
      !isLabelled(tag) &&
      !hasLabelElement(tag, source) &&
      !/(?:^|\s)type\s*=\s*\{?\s*['"](?:hidden|submit|button)['"]/.test(tag.attributes),
  },
];
const A11Y_TAGS = A11Y_RULES.map((rule) => rule.tag);

/** The findings in one file. A tag that takes attributes from elsewhere cannot be judged here. */
function a11yFindingsIn(file: string, source: string): A11yFinding[] {
  const findings: A11yFinding[] = [];
  for (const tag of openTags(source, A11Y_TAGS)) {
    const rule = A11Y_RULES.find((r) => r.tag === tag.name);
    if (!rule || hasSpread(tag) || !rule.broken(tag, source)) continue;
    findings.push({
      file,
      line: source.slice(0, tag.start).split("\n").length,
      rule: rule.id,
      snippet: source.slice(tag.start, tag.end).replace(/\s+/g, " ").slice(0, 120),
    });
  }
  return findings;
}

async function scanA11y(srcRoots: string[], root: string): Promise<A11yFinding[]> {
  const findings: A11yFinding[] = [];
  for (const root of srcRoots) {
    if (!(await pathExists(root))) continue;
    const files = walkSources(root, [".tsx", ".jsx", ".astro", ".vue"]);
    for (const file of files) {
      let content: string;
      try {
        content = await readFile(file, "utf-8");
      } catch {
        continue;
      }
      // Comments/docstrings are documentation, not rendered UI — strip before matching.
      findings.push(...a11yFindingsIn(relative(root, file), stripComments(content)));
    }
  }
  return findings;
}

interface TokenBypass {
  file: string;
  line: number;
  kind: "raw-hex" | "raw-px";
  match: string;
}

async function scanTokenBypass(
  srcRoots: string[],
  tokenFiles: string[],
  root: string,
): Promise<TokenBypass[]> {
  const findings: TokenBypass[] = [];
  for (const root of srcRoots) {
    if (!(await pathExists(root))) continue;
    const files = walkSources(root, [".ts", ".tsx", ".css", ".scss", ".module.css"]);
    for (const file of files) {
      // Allow token-definition files themselves to use raw values.
      if (tokenFiles.some((t) => file.includes(t))) continue;
      let content: string;
      try {
        content = await readFile(file, "utf-8");
      } catch {
        continue;
      }
      // Same comment-stripping as the a11y scan: a hex/px value in a comment
      // is prose, not a token bypass.
      const lines = stripComments(content).split("\n");
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const hex = line.match(/#[0-9a-f]{3,8}\b/i);
        if (hex) {
          findings.push({
            file: relative(root, file),
            line: i + 1,
            kind: "raw-hex",
            match: hex[0],
          });
        }
        const px = line.match(/\b\d{2,}px\b/);
        if (px && !line.includes("border")) {
          findings.push({
            file: relative(root, file),
            line: i + 1,
            kind: "raw-px",
            match: px[0],
          });
        }
      }
    }
  }
  return findings;
}

export async function checkDesign(
  opts: {
    srcRoots?: string[];
    tokenFiles?: string[];
    enforce?: boolean;
    baseline?: { a11y?: string[]; tokens?: string[] };
    cwd?: string;
  } = {},
): Promise<DesignCheckResult[]> {
  // The GOVERNED project's root. `runDesignGate` accepted a `cwd`, passed it to the baseline
  // loader, and then called this function without it — so the baseline came from B while the
  // files scanned came from A. A parameter that reaches one collaborator and not the next is the
  // same false green as no parameter at all.
  const root = opts.cwd ?? process.cwd();
  // Monorepo (#249): also scan each workspace's src/app/components — a Turborepo
  // full of tsx under apps/* must not read as "no components found".
  const rootDirs = opts.srcRoots ?? ["src", "app", "components"];
  const wsDirs = opts.srcRoots ? [] : workspaceSourceDirs(root, rootDirs);
  const srcRoots = [...rootDirs, ...wsDirs].map((d) => resolve(root, d));
  const tokenFiles = opts.tokenFiles ?? ["design-tokens", "tokens.ts", "theme.ts"];
  const enforce = opts.enforce ?? false;
  const results: DesignCheckResult[] = [];

  // Only run if at least one source root exists AND has tsx/jsx/component
  // files. kit's own src/ is pure TypeScript with no React, so this
  // returns "skip" here.
  let anyComponentRoot = false;
  for (const root of srcRoots) {
    if (await pathExists(root)) {
      const files = walkSources(root, [".tsx", ".jsx", ".astro", ".vue"]);
      if (files.length > 0) {
        anyComponentRoot = true;
        break;
      }
    }
  }
  if (!anyComponentRoot) {
    results.push({
      category: "design",
      name: "a11y (static scan)",
      status: "skip",
      detail:
        "no tsx/jsx/astro/vue files found (root + workspace src dirs) — if this is a monorepo, workspace resolution may have missed them",
    });
    return results;
  }

  // A11y
  const a11y = await scanA11y(srcRoots, root);
  const a11yBaseline = new Set(opts.baseline?.a11y ?? []);
  const newA11y = a11y.filter((f) => !a11yBaseline.has(`${f.file}:${f.rule}`));

  if (a11y.length === 0) {
    results.push({
      category: "design",
      name: "a11y (static scan)",
      status: "pass",
      detail: "no obvious a11y omissions",
    });
  } else if (newA11y.length === 0) {
    results.push({
      category: "design",
      name: "a11y (static scan)",
      status: "warn",
      detail: `${a11y.length} pre-existing a11y finding(s) (baseline-frozen)`,
      severity: "low",
    });
  } else {
    results.push({
      category: "design",
      name: "a11y (static scan)",
      status: enforce ? "fail" : "warn",
      detail: `${newA11y.length} new a11y finding(s) (${a11y.length} total)`,
      severity: enforce ? "high" : "medium",
      files: newA11y.slice(0, 10).map((f) => `${f.file}:${f.line} [${f.rule}] ${f.snippet}`),
    });
  }

  // Design tokens
  const tokenFindings = await scanTokenBypass(srcRoots, tokenFiles, root);
  const tokenBaseline = new Set(opts.baseline?.tokens ?? []);
  const newTokens = tokenFindings.filter(
    (f) => !tokenBaseline.has(`${f.file}:${f.kind}:${f.match}`),
  );

  if (tokenFindings.length === 0) {
    results.push({
      category: "design",
      name: "design-token consistency",
      status: "pass",
      detail: "no raw hex/px values found in components",
    });
  } else if (newTokens.length === 0) {
    results.push({
      category: "design",
      name: "design-token consistency",
      status: "warn",
      detail: `${tokenFindings.length} pre-existing raw value(s) (baseline-frozen)`,
      severity: "low",
    });
  } else {
    results.push({
      category: "design",
      name: "design-token consistency",
      status: enforce ? "fail" : "warn",
      detail: `${newTokens.length} new raw value(s) — should use design tokens`,
      severity: enforce ? "high" : "medium",
      files: newTokens.slice(0, 10).map((f) => `${f.file}:${f.line} ${f.kind}=${f.match}`),
    });
  }

  return results;
}

/** Exposed so `kit baseline freeze` can snapshot these into .kit-baseline.json. */
export async function collectDesignKeys(
  cwd: string = process.cwd(),
): Promise<{ a11y: string[]; tokens: string[] }> {
  const srcRoots = ["src", "app", "components"].map((d) => resolve(cwd, d));
  const a11y = await scanA11y(srcRoots, cwd);
  const tokens = await scanTokenBypass(srcRoots, ["design-tokens", "tokens.ts", "theme.ts"], cwd);
  return {
    a11y: a11y.map((f) => `${f.file}:${f.rule}`),
    tokens: tokens.map((f) => `${f.file}:${f.kind}:${f.match}`),
  };
}
