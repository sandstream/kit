import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  classifyProtectedPaths,
  DEFAULT_PROTECTED_PATH_RULES,
  loadProtectedPathRules,
} from "./review-protected-paths.js";

it("keeps the built-in defaults aligned with the shipped rule file", () => {
  assert.deepEqual(DEFAULT_PROTECTED_PATH_RULES, loadProtectedPathRules(process.cwd()));
});

it("names each protected class from the repository rule file", () => {
  const rules = loadProtectedPathRules(process.cwd());
  const paths = classifyProtectedPaths(
    [
      "docs/RELEASING.md",
      ".github/workflows/ci.yml",
      "src/secrets-rotate.ts",
      "src/read-only-surface.ts",
      "src/ordinary.ts",
    ],
    rules,
  );
  assert.deepEqual(paths, [
    { path: "docs/RELEASING.md", classes: ["release"] },
    { path: ".github/workflows/ci.yml", classes: ["github"] },
    { path: "src/secrets-rotate.ts", classes: ["secrets"] },
    { path: "src/read-only-surface.ts", classes: ["permissions"] },
  ]);
});

it("uses the shipped rules when a project has no rule file", () => {
  const root = mkdtempSync(join(tmpdir(), "kit-review-rules-"));
  try {
    const rules = loadProtectedPathRules(root);
    assert.deepEqual(classifyProtectedPaths([".github/workflows/ci.yml"], rules), [
      { path: ".github/workflows/ci.yml", classes: ["github"] },
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("protects the secrets and policy command surfaces", () => {
  const rules = loadProtectedPathRules(process.cwd());
  const gaps = [
    "src/commands/secrets.ts",
    "src/commands/secrets-onecli-keyname.test.ts",
    "src/commands/policy.ts",
    "src/commands/policy-approve.test.ts",
    "src/check-secrets-infisical.test.ts",
    "src/check-policy-ops.ts",
  ];
  const unprotected = gaps.filter((path) => classifyProtectedPaths([path], rules).length === 0);
  assert.deepEqual(unprotected, []);
});

it("protects the review gate's own decision code, not only the workflow that runs it", () => {
  // kit-research claude-code-review-at-anthropic-vs-kit: #762 changed the gate's decision code and
  // the gate approved it without a person, because only `.github/` was protected.
  const rules = loadProtectedPathRules(process.cwd());
  const gateCode = [
    "scripts/agent-review-gate.mjs",
    "scripts/agent-model-review.mjs",
    "scripts/github-app-token.mjs",
    "scripts/upstream-bump-pr.mjs",
    "src/review-protected-paths.ts",
    "src/review-protected-paths-github.ts",
  ];
  const unprotected = gateCode.filter((path) => classifyProtectedPaths([path], rules).length === 0);
  assert.deepEqual(unprotected, []);
  assert.deepEqual(classifyProtectedPaths(["scripts/other.mjs"], rules), []);
});

it("protects the guardrails an agent could otherwise loosen in a pull request", () => {
  // Each of these decides what a gate allows, or what a gate measures against. A pull request that
  // edited one could pass every check by loosening the check.
  const rules = loadProtectedPathRules(process.cwd());
  const guardrails = [
    "src/approval.ts",
    "src/approval-tokens.ts",
    "src/elevation.ts",
    "src/elevation-totp.ts",
    "src/environment.ts",
    "src/commands/auth.ts",
    "src/broker/gates.ts",
    "src/opencode-gate.ts",
    "docs/adr/0001-zero-llm-core.md",
    "src/adr.ts",
    "src/adr-derive.ts",
    "src/commands/adr.ts",
    "src/dependency-floor.test.ts",
    ".kit-baseline.json",
    "scripts/prepush.mjs",
    "scripts/prepush-lib.mjs",
    "eslint.config.js",
    ".semgrepignore",
    ".kit-secretsignore",
  ];
  const unprotected = guardrails.filter(
    (path) => classifyProtectedPaths([path], rules).length === 0,
  );
  assert.deepEqual(unprotected, []);
  assert.deepEqual(classifyProtectedPaths(["src/environment-report.ts"], rules), []);
});

it("protects the config and audit modules every gate reads, but not their neighbours", () => {
  // kit-research loops-and-graphs-vs-kit: src/config.ts (132 importers) and src/audit.ts (the log
  // every gate deny goes to) were approved on checks alone, like a file nothing imports.
  for (const rules of [loadProtectedPathRules(process.cwd()), DEFAULT_PROTECTED_PATH_RULES]) {
    assert.deepEqual(classifyProtectedPaths(["src/config.ts", "src/audit.ts"], rules), [
      { path: "src/config.ts", classes: ["permissions"] },
      { path: "src/audit.ts", classes: ["permissions"] },
    ]);
    assert.deepEqual(
      classifyProtectedPaths(["src/config-migrate.ts", "src/audit-log-view.ts"], rules),
      [],
    );
  }
});

it("protects gate-bash's refusal rules that live outside install-gate*", () => {
  // kit-research decision-sweep-2026-12-04, item 0.8: an agent pull request could weaken the
  // `gh pr merge` / `gh secret set` refusals in src/gh-token-actions.ts without the owner.
  const refusalRules = [
    "src/gh-token-actions.ts",
    "src/gh-token-actions.test.ts",
    "src/gate-bash-carriers.ts",
    "src/gate-bash-matcher.ts",
    "src/gate-bash-refusal.test.ts",
    "src/gate-self-edit.ts",
    "src/gate-self-edit-rules.ts",
    "src/gate-self-edit-codex.ts",
  ];
  for (const rules of [loadProtectedPathRules(process.cwd()), DEFAULT_PROTECTED_PATH_RULES]) {
    assert.deepEqual(
      classifyProtectedPaths(refusalRules, rules),
      refusalRules.map((path) => ({ path, classes: ["permissions"] })),
    );
    assert.deepEqual(classifyProtectedPaths(["src/gate-identity.ts", "src/gh-pr.ts"], rules), []);
  }
});

it("protects the modules the gates read a refusal from outside install-gate*", () => {
  // Each one decides a gate refusal, or holds what one depends on (deny rules, receipts, limits).
  const refusalModules = [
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
  ];
  for (const rules of [loadProtectedPathRules(process.cwd()), DEFAULT_PROTECTED_PATH_RULES]) {
    assert.deepEqual(
      classifyProtectedPaths(refusalModules, rules),
      refusalModules.map((path) => ({ path, classes: ["permissions"] })),
    );
    // Exact files: their tests and same-named neighbours stay ordinary.
    assert.deepEqual(
      classifyProtectedPaths(
        ["src/trail-guard-accept.test.ts", "src/triage-gate.test.ts", "src/release-urls.ts"],
        rules,
      ),
      [],
    );
  }
});

it("protects the rest of what a gate's verdict is computed from, as exact files", () => {
  // Re-traced from src/commands/gate.ts, src/gate.ts and src/gate-run.ts: the deny rules and the
  // reading of a gate hook command, the settings files the matcher and the exfil refusal read,
  // the triage run and cooling period behind the install refusal, the signed profile gate-egress
  // and gate-fs load, and the entries that dispatch a gate verb.
  const verdictModules = [
    "src/agent-config-strict.ts",
    "src/agent-config-hook-liveness.ts",
    "src/portable-gate.ts",
    "src/kit-wrapper.ts",
    "src/gate-settings.ts",
    "src/gate-liveness-user.ts",
    "src/utils/shellSplit.ts",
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
    "src/agent-sbom.ts",
    "src/skill-triage-binding.ts",
    "src/utils/powershell-download-exec.ts",
    "src/profile/schema.ts",
    "src/profile/sign.ts",
    "src/signed-file-pair.ts",
    "src/identity.ts",
    "src/cli.ts",
    "src/gate.ts",
    "src/gate-run.ts",
    "src/cli-policy.ts",
    "src/command-validation.ts",
    // Already covered by the src/install-gate prefix (#1327 split it out of install-gate.ts).
    "src/install-gate-heredoc.ts",
    // The triage scripts kit triage runs (repo metadata, copy signals, skill and plugin scans).
    "skills/triage/scripts/triage.py",
    "skills/triage/scripts/copy_signals.py",
    "skills/triage/scripts/skill_scan.py",
    "skills/triage/SKILL.md",
  ];
  for (const rules of [loadProtectedPathRules(process.cwd()), DEFAULT_PROTECTED_PATH_RULES]) {
    assert.deepEqual(
      classifyProtectedPaths(verdictModules, rules),
      verdictModules.map((path) => ({ path, classes: ["permissions"] })),
    );
    // Exact files: their tests, the CLI's other modules and the triage command's prompts stay ordinary.
    assert.deepEqual(
      classifyProtectedPaths(
        [
          "src/triage.test.ts",
          "src/triage-cooling.test.ts",
          "src/agent-config-strict.test.ts",
          "src/gate-run.test.ts",
          "src/cli-error.ts",
          "src/cli-shared.ts",
          "src/triage-prompt.ts",
          "src/triage-review.ts",
          "src/profile/hooks.ts",
          "src/airgap/provenance.ts",
          "src/agent-config-user.ts",
          "src/gate-identity.ts",
          "src/utils/flags.ts",
        ],
        rules,
      ),
      [],
    );
  }
});

it("protects the exception files the scanners and gates read their waivers from", () => {
  // kit-research envy-ast-misra-deviation-records-vs-kit: 6 of 9 exception files were not protected,
  // so a pull request could add a waiver and pass the scan that the waiver silenced.
  const exceptionFiles = [
    { path: "audit-exceptions.json", classes: ["github"] },
    { path: "guarddog-exceptions.json", classes: ["github"] },
    { path: ".trivyignore.yaml", classes: ["github"] },
    // Trivy also reads these by default when a scan does not name its ignore or config file.
    { path: ".trivyignore", classes: ["github"] },
    { path: "trivy.yaml", classes: ["github"] },
    { path: "trivy.yml", classes: ["github"] },
    { path: ".checkov.yaml", classes: ["github"] },
    { path: ".gitleaksignore", classes: ["secrets"] },
    { path: ".gitleaks.toml", classes: ["secrets"] },
    { path: ".kit-allowlist.json", classes: ["permissions"] },
    { path: ".kit-approvals.jsonl", classes: ["permissions"] },
    // The org trust anchor and the signed policy it verifies.
    { path: ".kit-policy.signers", classes: ["permissions"] },
    { path: ".kit-policy.toml", classes: ["permissions"] },
    { path: ".kit-policy.sig", classes: ["permissions"] },
  ];
  for (const rules of [loadProtectedPathRules(process.cwd()), DEFAULT_PROTECTED_PATH_RULES]) {
    assert.deepEqual(
      classifyProtectedPaths(
        exceptionFiles.map((file) => file.path),
        rules,
      ),
      exceptionFiles,
    );
    // Exact files: same-named neighbours stay ordinary.
    assert.deepEqual(
      classifyProtectedPaths(
        ["docs/guarddog-exceptions.md", ".kit-allowlist.json.bak", "trivy.yaml.example"],
        rules,
      ),
      [],
    );
  }
});

it("protects the code that reads a waiver file and decides what it covers", () => {
  // A pull request could leave the waiver file alone and widen what an entry covers instead.
  const waiverReaders = [
    { path: "src/audit-exceptions.ts", classes: ["github"] },
    { path: "src/guarddog-exceptions.ts", classes: ["github"] },
    { path: "scripts/npm-audit-gate.mjs", classes: ["github"] },
    { path: "src/check-security.ts", classes: ["secrets"] },
    { path: "src/security-policy.ts", classes: ["permissions"] },
  ];
  for (const rules of [loadProtectedPathRules(process.cwd()), DEFAULT_PROTECTED_PATH_RULES]) {
    assert.deepEqual(
      classifyProtectedPaths(
        waiverReaders.map((file) => file.path),
        rules,
      ),
      waiverReaders,
    );
    // Exact files: their tests and the GuardDog output parser, which reads no waiver, stay ordinary.
    assert.deepEqual(
      classifyProtectedPaths(
        [
          "src/audit-exceptions.test.ts",
          "src/check-security.test.ts",
          "src/check-security-guarddog.test.ts",
          "src/guarddog.ts",
        ],
        rules,
      ),
      [],
    );
  }
});
