import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { auditGitLabOidc } from "./ci-gitlab-oidc.js";
import { auditOidcTrustPolicy, runOidcTrustAudit } from "./oidc-trust-policy.js";
import { auditCiYaml, runPipelineAudit } from "./ci-audit.js";

describe("GitLab CI OIDC & static cloud keys (ci-gitlab-oidc)", () => {
  it("flags static AWS, GCP, and Azure credentials in .gitlab-ci.yml", () => {
    const yml = [
      "deploy:",
      "  image: amazon/aws-cli:2.15.0",
      "  variables:",
      "    AWS_ACCESS_KEY_ID: $AWS_ACCESS_KEY_ID",
      "    AWS_SECRET_ACCESS_KEY: $AWS_SECRET_ACCESS_KEY",
      "    GOOGLE_APPLICATION_CREDENTIALS: /tmp/sa.json",
      "    ARM_CLIENT_SECRET: $ARM_CLIENT_SECRET",
      "  script:",
      "    - aws s3 ls",
    ].join("\n");
    const findings = auditCiYaml(yml, ".gitlab-ci.yml");
    assert.ok(findings.some((f) => f.name.includes("static AWS")));
    assert.ok(findings.some((f) => f.name.includes("static GCP")));
    assert.ok(findings.some((f) => f.name.includes("static Azure")));
  });

  it("flags top-level default: id_tokens: but allows job-scoped id_tokens:", () => {
    const wide = [
      "default:",
      "  id_tokens:",
      "    AWS_ID_TOKEN:",
      "      aud: https://sts.amazonaws.com",
      "test:",
      "  script: npm test",
    ].join("\n");
    const wideFindings = auditGitLabOidc(wide, ".gitlab-ci.yml");
    assert.equal(wideFindings.length, 1);
    assert.match(wideFindings[0].name, /default:/);

    const scoped = [
      "deploy:",
      "  id_tokens:",
      "    AWS_ID_TOKEN:",
      "      aud: https://sts.amazonaws.com",
      "  script: aws sts assume-role-with-web-identity",
    ].join("\n");
    assert.deepEqual(auditGitLabOidc(scoped, ".gitlab-ci.yml"), []);
  });
});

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
