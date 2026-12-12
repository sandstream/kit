/**
 * Bare JS/TS lockfile installs in GitHub Actions that do not freeze the lockfile.
 *
 * `pnpm install`, `yarn install`, `bun install`, and bare `npm install` resolve and update the
 * dependency graph instead of verifying the committed lockfile. In pnpm v12 (`GHSA-jg5c-8mvg-5wph`),
 * the frozen-lockfile path runs store-containment validation before materialization while the fresh
 * resolution path skips it, turning a crafted dependency manifest into an arbitrary file write in CI
 * (`kit-research pnpm-ghsa-jg5c-8mvg-5wph-gvs-escape-vs-kit`).
 *
 * Flags bare lockfile installs in `run:` steps (no package operands):
 *   - `pnpm install` / `pnpm i` without `--frozen-lockfile` (or `--offline`);
 *   - `yarn install` without `--frozen-lockfile`, `--immutable`, or `--offline`;
 *   - `bun install` / `bun i` without `--frozen-lockfile`;
 *   - `npm install` / `npm i` without `--package-lock-only` or `--dry-run` (use `npm ci`).
 *
 * Named package installs (`npm i foo`, `pnpm i bar`) are covered by `gha-unpinned-install.ts` and
 * skipped here to avoid double-reporting. Deterministic line scan, no YAML dependency.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { workflowFindingSource } from "./gha-finding-evidence.js";
import { runCommands } from "./gha-install-scripts.js";
import { at } from "./gha-lines.js";
import { parseJobs } from "./gha-skip-gate.js";

const FROZEN_RULE = {
  id: "CWE-829",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/829.html",
  title: "Inclusion of Functionality from Untrusted Control Sphere",
};

const PREFIXES = new Set([
  "sudo",
  "env",
  "time",
  "exec",
  "nohup",
  "command",
  "then",
  "do",
  "else",
  "!",
  "{",
]);
const ENV_ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** Flags that take the next token as their value, so the value is not mistaken for a package name. */
const VALUE_FLAGS = new Set([
  "-C",
  "--dir",
  "--prefix",
  "--filter",
  "-F",
  "--registry",
  "--store-dir",
  "--cache",
  "--cwd",
  "--omit",
  "--include",
  "--loglevel",
  "--reporter",
  "--workspace",
  "-w",
  "--config",
  "--userconfig",
]);

interface NonFrozenHit {
  line: number;
  manager: string;
  command: string;
}

function splitChain(line: string): string[] {
  return line
    .split(/&&|\|\||[;|]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function stripPrefixes(tokens: string[]): string[] {
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i]!;
    if (ENV_ASSIGN.test(t) || PREFIXES.has(t)) {
      i++;
      continue;
    }
    if (i > 0 && (tokens[i - 1] === "sudo" || tokens[i - 1] === "env") && t.startsWith("-")) {
      i++;
      continue;
    }
    break;
  }
  return tokens.slice(i);
}

function isBareInstall(args: string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") return i === args.length - 1;
    if (a.startsWith("-")) {
      if (!a.includes("=") && VALUE_FLAGS.has(a)) i++;
      continue;
    }
    return false; // has a positional package name or path
  }
  return true;
}

function hasFlag(args: string[], names: readonly string[]): boolean {
  return args.some((a) => names.some((n) => a === n || a === `${n}=true`));
}

function checkSegment(segment: string): { manager: string; command: string } | null {
  const tokens = stripPrefixes(segment.split(/\s+/).filter(Boolean));
  const manager = tokens[0];
  const sub = tokens[1];
  if (!manager || !sub) return null;
  const args = tokens.slice(2);
  if (!isBareInstall(args)) return null;

  if (manager === "pnpm" && (sub === "install" || sub === "i")) {
    if (hasFlag(args, ["--frozen-lockfile", "--offline"])) return null;
    return { manager, command: `${manager} ${sub}` };
  }
  if (manager === "yarn" && sub === "install") {
    if (hasFlag(args, ["--frozen-lockfile", "--immutable", "--offline"])) return null;
    return { manager, command: "yarn install" };
  }
  if (manager === "bun" && (sub === "install" || sub === "i")) {
    if (hasFlag(args, ["--frozen-lockfile"])) return null;
    return { manager, command: `${manager} ${sub}` };
  }
  if (manager === "npm" && (sub === "install" || sub === "i")) {
    if (hasFlag(args, ["--package-lock-only", "--dry-run"])) return null;
    return { manager, command: `${manager} ${sub}` };
  }
  return null;
}

/** Non-frozen bare JS/TS lockfile installs in a workflow file's `run:` steps. Pure. */
export function auditFrozenLockfile(content: string, file: string): SecurityCheckResult[] {
  const hits: NonFrozenHit[] = [];
  for (const job of parseJobs(content)) {
    const body = job.body.split("\n");
    for (const [offset, cmd] of runCommands(body)) {
      const line = job.bodyStartLine + offset;
      for (const seg of splitChain(cmd)) {
        const hit = checkSegment(seg);
        if (hit) hits.push({ line, ...hit });
      }
    }
  }
  if (hits.length === 0) return [];
  const lines = [...new Set(hits.map((h) => h.line))];
  const summary = hits
    .slice(0, 4)
    .map((h) => `${at(file, h.line)} (${h.command})`)
    .join(", ");
  const more = hits.length > 4 ? ` (+${hits.length - 4} more)` : "";
  return [
    {
      category: "supply-chain",
      name: `non-frozen CI install (${file})`,
      status: "warn",
      severity: "medium",
      detail: `${summary}${more}: bare lockfile install without a frozen-lockfile flag resolves dependencies fresh in CI instead of enforcing the committed lockfile`,
      suggestion:
        "use `npm ci`, `pnpm install --frozen-lockfile`, `yarn install --immutable` (or `--frozen-lockfile`), or `bun install --frozen-lockfile` in CI workflows",
      rule: FROZEN_RULE,
      findingSources: [workflowFindingSource(file, "gha-non-frozen-install", "medium", lines)],
    },
  ];
}
