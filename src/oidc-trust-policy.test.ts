import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { auditOidcTrustPolicy, runOidcTrustAudit } from "./oidc-trust-policy.js";
import { runPipelineAudit } from "./ci-audit.js";

describe("OIDC trust-policy audit (Terraform & CloudFormation)", () => {
  it("flags Terraform IAM trust policy trusting GitHub OIDC without a :sub condition", () => {
    const tf = [
      'data "aws_iam_policy_document" "gha" {',
      "  statement {",
      '    actions = ["sts:AssumeRoleWithWebIdentity"]',
      "    principals {",
      '      type = "Federated"',
      '      identifiers = ["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"]',
      "    }",
      "    condition {",
      '      test = "StringEquals"',
      '      variable = "token.actions.githubusercontent.com:aud"',
      '      values = ["sts.amazonaws.com"]',
      "    }",
      "  }",
      "}",
    ].join("\n");
    const findings = auditOidcTrustPolicy(tf, "infra/oidc.tf");
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, "high");
    assert.match(findings[0].detail, /without a :sub claim constraint/);
  });

  it("flags wildcard repo:org/* :sub condition in Terraform and CloudFormation", () => {
    const cfn = [
      "Resources:",
      "  DeployRole:",
      "    Type: AWS::IAM::Role",
      "    Properties:",
      "      AssumeRolePolicyDocument:",
      "        Statement:",
      "          - Effect: Allow",
      "            Action: sts:AssumeRoleWithWebIdentity",
      "            Principal:",
      "              Federated: arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
      "            Condition:",
      "              StringLike:",
      '                token.actions.githubusercontent.com:sub: "repo:acme/*"',
    ].join("\n");
    const findings = auditOidcTrustPolicy(cfn, "infra/role.yaml");
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, "high");
    assert.match(findings[0].name, /wildcard/);
  });

  it("passes cleanly when :sub is scoped to a specific repo and ref", () => {
    const tf = [
      'data "aws_iam_policy_document" "gha" {',
      "  statement {",
      '    actions = ["sts:AssumeRoleWithWebIdentity"]',
      "    principals {",
      '      type = "Federated"',
      '      identifiers = ["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"]',
      "    }",
      "    condition {",
      '      test = "StringEquals"',
      '      variable = "token.actions.githubusercontent.com:sub"',
      '      values = ["repo:acme/webapp:ref:refs/heads/main"]',
      "    }",
      "  }",
      "}",
    ].join("\n");
    assert.deepEqual(auditOidcTrustPolicy(tf, "infra/oidc.tf"), []);
  });

  it("wires runOidcTrustAudit into runPipelineAudit on a temp repo", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-oidc-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "infra"), { recursive: true });
    writeFileSync(
      join(dir, "infra", "oidc.tf"),
      'actions = ["sts:AssumeRoleWithWebIdentity"]\nidentifiers = ["token.actions.githubusercontent.com"]\n',
    );
    const direct = runOidcTrustAudit(dir);
    assert.equal(direct.length, 1);
    const pipeline = runPipelineAudit(dir);
    assert.ok(pipeline.some((r) => r.name.includes("unscoped GitHub Actions OIDC")));
  });
});
