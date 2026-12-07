import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  formatHitlBlock,
  hitlBlockForService,
  hitlBlocksForSecrets,
  hitlBlocksForSecurity,
  formatHitlSections,
  mergeHitlBlocks,
} from "./hitl.js";
import type { SecurityCheckResult } from "./check-security.js";
import type { kitConfig } from "./config.js";

describe("HITL formatter", () => {
  it("renders the copyable human-in-the-loop contract", () => {
    const text = formatHitlBlock({
      blocker: "stripe is not authenticated",
      owner: "provider admin",
      reason: "auth / browser / external account",
      steps: ["Run `kit login --service stripe`.", "Run `kit check --category services`."],
      respondWith: "stripe authenticated; no secret values pasted",
      agentContinuesWith: "kit check --category services",
    });

    assert.match(text, /^HITL required$/m);
    assert.match(text, /^Blocker: stripe is not authenticated$/m);
    assert.match(text, /^Owner: provider admin$/m);
    assert.match(text, /^Why the agent cannot resolve this: auth \/ browser \/ external account$/m);
    assert.match(text, /^Do this:$/m);
    assert.match(text, /^1\. Run `kit login --service stripe`\.$/m);
    assert.match(text, /^Respond with: stripe authenticated; no secret values pasted$/m);
    assert.match(text, /^Agent continues with: kit check --category services$/m);
  });

  it("builds a service auth block with login, secret names, and re-check", () => {
    const config: kitConfig = {
      services: {
        stripe: { login: "stripe login", check: "stripe config --list" },
      },
      secrets: {
        keys: {
          STRIPE_SECRET_KEY: { source: "env" },
          STRIPE_WEBHOOK_SECRET: { source: "env" },
        },
      },
    };

    const block = hitlBlockForService(
      {
        name: "stripe",
        checkCommand: "stripe config --list",
        authenticated: false,
        output: "Command failed",
      },
      config,
    );

    assert.ok(block);
    assert.equal(block.owner, "provider admin");
    assert.equal(block.reason, "auth / browser / external account");
    assert.match(block.steps.join("\n"), /kit login --service stripe/);
    assert.match(block.steps.join("\n"), /STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET/);
    assert.equal(block.agentContinuesWith, "kit check --category services,secrets");
  });

  it("treats informational service checks as provider UI / DSN work", () => {
    const config: kitConfig = {
      services: {
        sentry: {
          login: "# sentry - no CLI login; get DSN from https://sentry.io",
          check: "# sentry - check SENTRY_DSN is set",
        },
      },
    };

    const block = hitlBlockForService(
      {
        name: "sentry",
        checkCommand: "# sentry - check SENTRY_DSN is set",
        authenticated: false,
        informational: true,
        output: "sentry - check SENTRY_DSN is set",
      },
      config,
    );

    assert.ok(block);
    assert.equal(block.reason, "provider UI / external account / secret");
    assert.match(block.steps.join("\n"), /get DSN from https:\/\/sentry\.io/);
    assert.match(block.steps.join("\n"), /SENTRY_DSN/);
  });

  it("groups missing secrets by backend and names keys without values", () => {
    const [block] = hitlBlocksForSecrets([
      {
        name: "DATABASE_URL",
        source: "env",
        available: false,
        detail: "Not set in environment",
      },
      {
        name: "SENTRY_DSN",
        source: "env",
        available: false,
        detail: "Not set in environment",
      },
    ]);

    assert.ok(block);
    assert.equal(block.blocker, "2 env secrets unavailable: DATABASE_URL, SENTRY_DSN");
    assert.equal(block.reason, "secret / config");
    assert.match(block.steps.join("\n"), /kit secrets set <KEY> --stdin/);
  });

  it("turns didNotRun security checks into setup handoff", () => {
    const [block] = hitlBlocksForSecurity([
      {
        category: "supply-chain",
        name: "osv-scanner",
        status: "warn",
        detail: "osv-scanner not installed",
        didNotRun: true,
        suggestion: "Install osv-scanner.",
      },
    ]);

    assert.ok(block);
    assert.equal(block.blocker, "osv-scanner did not run");
    assert.equal(block.reason, "scanner/check setup");
    assert.match(block.steps.join("\n"), /Install osv-scanner/);
  });
});

describe("HITL for incomplete scans with findings", () => {
  it("distinguishes findings from incomplete scanner setup", () => {
    const [block] = hitlBlocksForSecurity([
      {
        category: "exposure",
        name: "built bundle secrets",
        status: "fail",
        detail: "a bundle contains a credential; another map was not scanned",
        didNotRun: true,
        scanIncomplete: true,
        hasFindings: true,
      },
    ]);
    assert.equal(block.reason, "security finding and incomplete scan");
    assert.match(block.blocker, /found an issue and did not finish/);
    assert.match(block.steps.join("\n"), /Investigate the reported finding and complete the scan/);
    assert.doesNotMatch(block.steps.join("\n"), /Fix setup/);
  });

  it("gives an incomplete scan its own handoff", () => {
    const [block] = hitlBlocksForSecurity([
      {
        category: "exposure",
        name: "bundle",
        status: "fail",
        detail: "map exceeds limit",
        didNotRun: true,
        scanIncomplete: true,
      },
    ]);
    assert.equal(block.reason, "incomplete scan");
    assert.match(block.blocker, /did not finish/);
    assert.match(block.steps.join("\n"), /Resolve the incomplete scan/);
    assert.doesNotMatch(block.steps.join("\n"), /Fix setup/);
  });
});

/**
 * kit's own repository printed two identical "Do this" blocks for one missing trivy, one for its
 * container scan and one for its IaC scan, among blocks that were all setup and no decision
 * (kit-research `human-needs-genie-needs-vs-kit`, A5).
 */
describe("HITL blocks that share a cause", () => {
  const trivy = (name: string): SecurityCheckResult => ({
    category: "supply-chain",
    name,
    status: "warn",
    detail: "trivy not installed",
    didNotRun: true,
    suggestion: "mise use aqua:aquasecurity/trivy  (or: brew install trivy)",
  });
  const finding: SecurityCheckResult = {
    category: "secrets",
    name: "secrets scan",
    status: "warn",
    detail: "1 file with a secret-shaped string",
    didNotRun: true,
    scanIncomplete: true,
    hasFindings: true,
  };

  it("merges two rows that need the same missing tool into one block", () => {
    const blocks = hitlBlocksForSecurity([
      trivy("trivy container scan"),
      trivy("trivy config (IaC)"),
    ]);
    assert.equal(blocks.length, 2);
    const merged = mergeHitlBlocks(blocks);
    assert.equal(merged.length, 1);
    assert.equal(merged[0].blocker, "trivy container scan, trivy config (IaC) did not run");
    assert.deepEqual(merged[0].steps, blocks[0].steps);
    assert.match(merged[0].respondWith, /^trivy container scan, trivy config \(IaC\) runs or/);
  });

  it("keeps blocks with different steps apart", () => {
    const other = { ...trivy("license check"), suggestion: "Install license-checker." };
    assert.equal(mergeHitlBlocks(hitlBlocksForSecurity([trivy("a"), other])).length, 2);
  });

  it("files a scanner that could not run as setup and a finding as a decision", () => {
    const [setup] = hitlBlocksForSecurity([trivy("trivy container scan")]);
    const [decision] = hitlBlocksForSecurity([finding]);
    assert.equal(setup.kind, "setup");
    assert.equal(decision.kind, undefined);
  });

  it("prints decisions first, then setup under a heading that says it is setup", () => {
    const text = formatHitlSections(
      hitlBlocksForSecurity([trivy("trivy container scan"), finding, trivy("trivy config (IaC)")]),
    );
    const decisions = text.indexOf("Decisions for a person (1)");
    const setup = text.indexOf("Setup gaps, not decisions (1)");
    assert.ok(decisions >= 0 && setup > decisions, text);
    assert.equal(text.match(/^HITL required$/gm)?.length, 2, text);
    assert.ok(text.indexOf("secrets scan found an issue") < setup, text);
  });

  it("prints no decisions heading when every block is setup", () => {
    const text = formatHitlSections(hitlBlocksForSecurity([trivy("trivy container scan")]));
    assert.doesNotMatch(text, /Decisions for a person/);
    assert.match(text, /^Setup gaps, not decisions \(1\)/);
  });
});
