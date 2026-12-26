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
      // Says which area, and so which owner, a source file belongs to (ADR-0014).
      "contracts/areas.json",
      "scripts/agent-model-review.mjs",
      "scripts/github-app-token.mjs",
      // Holds the scanner-bump App's key and pushes as that App.
      "scripts/upstream-bump-pr.mjs",
      // Decides which pull requests must open with the four lines the owner reads.
      "scripts/pr-decision-lines.mjs",
      // What the gates measure against: the frozen baseline, lint and scan exclusions, and the
      // test that enforces ADR-0002's dependency floor.
      ".kit-baseline.json",
      "eslint.config.js",
      ".semgrepignore",
      "src/dependency-floor.test.ts",
      // The waivers the vulnerability, malware and IaC scans read: a new entry silences a finding,
      // so it needs a person to merge (kit-research envy-ast-misra-deviation-records-vs-kit).
      "audit-exceptions.json",
      "guarddog-exceptions.json",
      ".trivyignore.yaml",
      // Trivy reads these by default when a scan does not name its ignore or config file.
      ".trivyignore",
      "trivy.yaml",
      "trivy.yml",
      ".checkov.yaml",
      // The code that reads those waivers and decides what an entry covers.
      "src/audit-exceptions.ts",
      "src/guarddog-exceptions.ts",
      "scripts/npm-audit-gate.mjs",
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
      // The secret scanner's own waivers: fingerprints and the path allowlist.
      ".gitleaksignore",
      ".gitleaks.toml",
      // The security check: it applies .kit-secretsignore and the audit and GuardDog waivers.
      "src/check-security.ts",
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
      "src/gate-mcp.ts",
      "src/gate-mcp-commands.ts",
      "src/commands/gate-mcp.ts",
      "src/agent-config-mcp-gate.ts",
      "src/release-url.ts",
      "src/triage-receipt.ts",
      // What the gates read a verdict from beyond their refusal modules, re-traced from
      // src/commands/gate.ts, src/gate.ts and src/gate-run.ts. Deny rules and the reading of a gate
      // hook command: KIT_DENY_RULES, GATE_SUBCOMMANDS and the wrapper and portable forms they match.
      "src/agent-config-strict.ts",
      "src/agent-config-hook-liveness.ts",
      "src/portable-gate.ts",
      "src/kit-wrapper.ts",
      // The settings files gate-bash's matcher and the exfil refusal read (project and user level), and
      // the tokenizer that finds a gate verb in a hook command.
      "src/gate-settings.ts",
      "src/gate-liveness-user.ts",
      "src/utils/shellSplit.ts",
      // The triage run behind the install refusal: its PASS/WARN/FAIL, the per-ecosystem registry
      // lookups, the cooling period and its waivers, the sandbox, and the air-gap registries it uses.
      "src/triage.ts",
      "src/triage-npm-bins.ts",
      "src/triage-warnings.ts",
      "src/triage-cargo.ts",
      "src/triage-gem.ts",
      "src/triage-go.ts",
      "src/triage-registry.ts",
      "src/triage-cooling.ts",
      "src/triage-cooling-npm-advisories.ts",
      "src/triage-cooling-pypi.ts",
      "src/triage-current-version.ts",
      "src/triage-sandbox.ts",
      "src/triage-sandbox-binary.ts",
      "src/triage-sandbox-blob.ts",
      "src/airgap/config.ts",
      // Which skill folders the skill-dir refusal watches, and the digest a skill receipt is bound to.
      // The PowerShell download-and-run patterns the pipe-to-interpreter refusal reads.
      "src/agent-sbom.ts",
      "src/skill-triage-binding.ts",
      "src/utils/powershell-download-exec.ts",
      // The signed profile gate-egress and gate-fs load, and the signature check under it.
      "src/profile/schema.ts",
      "src/profile/sign.ts",
      "src/signed-file-pair.ts",
      "src/identity.ts",
      // The entries that dispatch a gate verb: the full CLI, the slim gate entry, its dispatcher, the
      // usage, read-only and policy steps before a handler, and the argument normalisation.
      "src/cli.ts",
      "src/gate.ts",
      "src/gate-run.ts",
      "src/cli-policy.ts",
      "src/command-validation.ts",
      // The dependency allowlist the install policy reads, and the signed approval tokens.
      ".kit-allowlist.json",
      ".kit-approvals.jsonl",
      // The org trust anchor, the signed policy it verifies, and the allowlist's reader.
      ".kit-policy.signers",
      ".kit-policy.toml",
      ".kit-policy.sig",
      "src/security-policy.ts",
      "contracts/gate-bypass-ledger.tsv",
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
      // The repo/skill/plugin triage logic itself: `kit triage` runs these scripts, so a change to
      // them changes what an install or a repo is judged to be, like src/triage.ts.
      "skills/triage/",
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
