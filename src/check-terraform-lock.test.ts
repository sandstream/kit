/**
 * kit-research hashicorp-ci-bots-hcp-terraform-incident-vs-kit: a Terraform root module whose
 * provider lock is missing or not committed resolves providers afresh on every `terraform init`.
 * `kit check` had no row for it.
 */
import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkTerraformLock } from "./check-terraform-lock.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const PROVIDER =
  'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws" }\n  }\n}\n\nprovider "aws" {\n  region = "eu-north-1"\n}\n';
const CHILD =
  'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws" }\n  }\n}\nresource "aws_s3_bucket" "b" {}\n';
const LOCK = '# This file is maintained automatically by "terraform init".\n';

function repo(t: TestContext, files: Record<string, string>, commit: string[] = []): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-tf-lock-"));
  t.after(() => rmTemp(dir));
  const git = (...args: string[]) =>
    execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", ...args], {
      cwd: dir,
      stdio: "ignore",
    });
  git("init", "-q");
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, ...rel.split("/"))), { recursive: true });
    writeFileSync(join(dir, ...rel.split("/")), text);
  }
  if (commit.length) {
    git("add", "--", ...commit);
    git("commit", "-q", "-m", "fixture");
  }
  return dir;
}

describe("kit check: Terraform provider lock", () => {
  it("warns on a root module with no lock file and on one with an uncommitted lock", async (t) => {
    const dir = repo(
      t,
      {
        "infra/prod/main.tf": PROVIDER,
        "infra/stage/main.tf": PROVIDER,
        "infra/stage/.terraform.lock.hcl": LOCK,
      },
      ["infra/prod/main.tf", "infra/stage/main.tf"],
    );
    const [row, ...rest] = await checkTerraformLock(dir);
    assert.equal(rest.length, 0);
    assert.equal(row?.status, "warn");
    assert.equal(row?.category, "supply-chain");
    assert.match(row!.detail, /^2 of 2 Terraform root module\(s\)/);
    assert.match(row!.detail, /no \.terraform\.lock\.hcl in infra\/prod\//);
    assert.match(row!.detail, /\.terraform\.lock\.hcl not committed in infra\/stage\//);
  });

  it("passes when every root module commits its lock", async (t) => {
    const dir = repo(t, { "main.tf": PROVIDER, ".terraform.lock.hcl": LOCK }, [
      "main.tf",
      ".terraform.lock.hcl",
    ]);
    const rows = await checkTerraformLock(dir);
    assert.deepEqual(
      rows.map((r) => [r.status, r.detail]),
      [["pass", "1 Terraform root module(s) commit .terraform.lock.hcl"]],
    );
  });

  it("gives no row without Terraform, for child modules, or for .terraform/ caches", async (t) => {
    assert.deepEqual(await checkTerraformLock(repo(t, { "README.md": "x\n" })), []);
    const dir = repo(t, {
      "modules/vpc/main.tf": CHILD,
      "app/.terraform/modules/x/main.tf": PROVIDER,
      "app/variables.tf": 'variable "region" {}\n',
    });
    assert.deepEqual(await checkTerraformLock(dir), []);
  });
});
