/** Review classes that require a person before merge. The rule file is protected too. */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type ProtectedClass = "release" | "github" | "secrets" | "permissions";
type Patterns = { exact: string[]; prefix: string[] };
export type ProtectedPathRules = Record<ProtectedClass, Patterns>;

const CLASSES: readonly ProtectedClass[] = ["release", "github", "secrets", "permissions"];

/** Built-in fallback for projects whose base has no rule file. */
export const DEFAULT_PROTECTED_PATH_RULES: ProtectedPathRules = {
  release: {
    exact: ["package.json", "package-lock.json", "docs/RELEASING.md"],
    prefix: [".github/workflows/publish", "packages/"],
  },
  // The review gate's own code: a change to what decides approval is approved by a person.
  github: {
    exact: [
      "scripts/agent-review-gate.mjs",
      "scripts/agent-model-review.mjs",
      "scripts/github-app-token.mjs",
      // What the gates measure against: the frozen baseline, lint and scan exclusions, and the
      // test that enforces ADR-0002's dependency floor.
      ".kit-baseline.json",
      "eslint.config.js",
      ".semgrepignore",
      "src/dependency-floor.test.ts",
    ],
    prefix: [
      ".github/",
      "src/review-protected-paths",
      // The local gate, and the architecture decisions with the code that enforces them.
      "scripts/prepush",
      "docs/adr/",
      "src/adr",
      "src/commands/adr",
    ],
  },
  secrets: {
    exact: [
      "src/check-secrets.ts",
      "src/audit-secrets.ts",
      "src/agent-audit.ts",
      "src/utils/redactSecrets.ts",
      ".kit-secretsignore",
    ],
    prefix: [
      "src/secrets",
      "src/secret-",
      "src/check-secrets",
      "src/commands/secrets",
      "src/vault-",
      "src/keystore/",
      "src/audit-anchor",
      ".env",
    ],
  },
  permissions: {
    exact: [
      "src/agent-config.ts",
      "src/commands/gate.ts",
      "src/hook-floor.ts",
      "src/environment.ts",
      "src/commands/auth.ts",
      // The widest modules a gate reads: the config every gate is configured from (132
      // importers) and the audit log every gate deny is written to. kit-research
      // loops-and-graphs-vs-kit: both were approved on the same terms as a leaf file.
      "src/config.ts",
      "src/audit.ts",
      // The other modules a gate reads a refusal from, outside install-gate*: gate-bash's nested-agent,
      // trusted-root and orchestration-tool refusals, the triage gate and the receipts and release
      // URLs it looks up, the deny rules gate-self-edit holds, gate-env's secret writes, the trail
      // guard, the stop switch and gate-limits' session limits. Exact files, so their tests and
      // neighbours stay ordinary.
      "src/nested-agent-bypass.ts",
      "src/ca-trust-store.ts",
      "src/kit-deny-rules.ts",
      "src/triage-gate.ts",
      "src/env-write-gate.ts",
      "src/trail-guard.ts",
      "src/stop-switch.ts",
      "src/session-limits.ts",
      "src/orchestration-mcp-tools.ts",
      "src/release-url.ts",
      "src/triage-receipt.ts",
    ],
    prefix: [
      // Every module the install gate is built from, not only its entry file.
      "src/install-gate",
      // What gate-bash refuses outside install-gate*: the GitHub token actions (`gh pr merge`,
      // `gh secret set`, ...), the carriers it reads through (`sh -c`, `env`, `xargs`, ...), the
      // hook matcher that decides which shell tools reach it, and the refusals of edits that would
      // unwire a gate or a deny rule (kit-research decision-sweep-2026-12-04, item 0.8).
      "src/gh-token-actions",
      "src/gate-bash-",
      "src/gate-self-edit",
      "src/opencode-gate",
      // Human approval and elevation, and the egress broker's gates.
      "src/approval",
      "src/elevation",
      "src/broker/",
      "src/exec-broker/",
      "src/read-only-",
      "src/policy",
      "src/check-policy",
      "src/commands/policy",
      "src/governance",
      "src/rbac/",
    ],
  },
};

function strings(value: unknown): string[] {
  if (
    !Array.isArray(value) ||
    !value.every((item) => typeof item === "string" && item.length > 0)
  ) {
    throw new Error("invalid protected path rule list");
  }
  return value as string[];
}

export function parseProtectedPathRules(json: string): ProtectedPathRules {
  const parsed: unknown = JSON.parse(json);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("invalid protected path rules");
  }
  const source = parsed as Record<string, unknown>;
  const rules = {} as ProtectedPathRules;
  for (const category of CLASSES) {
    const entry = source[category];
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error(`missing protected path class ${category}`);
    }
    const values = entry as Record<string, unknown>;
    rules[category] = { exact: strings(values.exact), prefix: strings(values.prefix) };
  }
  return rules;
}

export function loadProtectedPathRules(root: string): ProtectedPathRules {
  const projectRules = join(root, ".github", "kit-protected-paths.json");
  const shippedRules = new URL("../.github/kit-protected-paths.json", import.meta.url);
  return parseProtectedPathRules(
    readFileSync(existsSync(projectRules) ? projectRules : shippedRules, "utf8"),
  );
}

/** Keep the old and new protections until the rule change is approved. */
export function unionProtectedPathRules(
  base: ProtectedPathRules,
  head: ProtectedPathRules | null,
): ProtectedPathRules {
  const rules = {} as ProtectedPathRules;
  for (const category of CLASSES) {
    rules[category] = {
      exact: [...new Set([...base[category].exact, ...(head?.[category].exact ?? [])])],
      prefix: [...new Set([...base[category].prefix, ...(head?.[category].prefix ?? [])])],
    };
  }
  return rules;
}

export function classifyProtectedPaths(
  paths: string[],
  rules: ProtectedPathRules,
): { path: string; classes: ProtectedClass[] }[] {
  const matched: { path: string; classes: ProtectedClass[] }[] = [];
  for (const path of paths) {
    const classes = CLASSES.filter((category) => {
      const rule = rules[category];
      return (
        (category === "github" && path === ".github/kit-protected-paths.json") ||
        rule.exact.includes(path) ||
        rule.prefix.some((prefix) => path.startsWith(prefix))
      );
    });
    if (classes.length > 0) matched.push({ path, classes });
  }
  return matched;
}
