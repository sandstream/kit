import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { auditGitLabOidc } from "./ci-gitlab-oidc.js";
import { auditCiYaml } from "./ci-audit.js";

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
