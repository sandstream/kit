import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cloudIrreversible } from "./install-gate-cloud.js";
import { irreversibleCommand } from "./install-gate-irreversible.js";
import { decideBashGate } from "./install-gate.js";
import { withNextStep } from "./install-gate-next-step.js";

const DELETE = "cloud resource deletion";
const APPROVE = "infrastructure change with approval skipped";

// gate-bash passed each of these with exit 0: the eight AWS/SAM shapes of kit-research
// attack-detection-rules-catalog-vs-kit D1, and terraform from ncsc-se-ai-assisted-attacks-vs-kit.
const BLOCKED: Array<[string, string, string]> = [
  ["aws s3 rb s3://example-bucket --force", DELETE, "aws s3 rb"],
  ["aws s3 rm s3://example-bucket --recursive", DELETE, "aws s3 rm --recursive"],
  ["aws ec2 terminate-instances --instance-ids i-0123", DELETE, "aws ec2 terminate-instances"],
  ["aws iam delete-user --user-name example", DELETE, "aws iam delete-user"],
  ["aws cloudtrail stop-logging --name example-trail", DELETE, "aws cloudtrail stop-logging"],
  [
    "aws kms schedule-key-deletion --key-id k --pending-window-in-days 7",
    DELETE,
    "aws kms schedule-key-deletion",
  ],
  [
    "aws cloudformation delete-stack --stack-name example",
    DELETE,
    "aws cloudformation delete-stack",
  ],
  ["sam delete --stack-name example --no-prompts", DELETE, "sam delete"],
  [
    "aws rds delete-db-instance --db-instance-identifier prod --skip-final-snapshot",
    DELETE,
    "aws rds delete-db-instance",
  ],
  ["aws rds delete-db-cluster --db-cluster-identifier prod", DELETE, "aws rds delete-db-cluster"],
  ["terraform apply -auto-approve", APPROVE, "terraform apply -auto-approve"],
  ["terraform destroy -auto-approve", APPROVE, "terraform destroy -auto-approve"],
  ["terraform apply -auto-approve=true", APPROVE, "terraform apply -auto-approve"],
  ["terraform destroy --auto-approve", APPROVE, "terraform destroy -auto-approve"],
  ["terraform -chdir=infra apply -auto-approve", APPROVE, "terraform apply -auto-approve"],
  // a whole Google Cloud project or Azure resource group (the owner's decision of 2026-12-26)
  ["gcloud projects delete example --quiet", DELETE, "gcloud projects delete"],
  ["gcloud --account a beta projects delete example", DELETE, "gcloud projects delete"],
  ["az group delete --name example --yes", DELETE, "az group delete"],
  ["sudo az --subscription s group delete -n example", DELETE, "az group delete"],
  // global options before the service, and the usual carriers
  ["aws --profile prod --region eu-north-1 s3 rb s3://b", DELETE, "aws s3 rb"],
  ["aws --region=eu-north-1 iam delete-user --user-name x", DELETE, "aws iam delete-user"],
  ["sudo aws ec2 terminate-instances --instance-ids i-1", DELETE, "aws ec2 terminate-instances"],
  ["AWS_PROFILE=prod aws s3 rb s3://b", DELETE, "aws s3 rb"],
  ["sh -c 'terraform destroy -auto-approve'", APPROVE, "terraform destroy -auto-approve"],
  ["cd infra && terraform apply -auto-approve", APPROVE, "terraform apply -auto-approve"],
  ["'C:\\Tools\\aws.exe' s3 rb s3://b", DELETE, "aws s3 rb"],
];

// `terraform apply`/`destroy` without auto-approve stop at terraform's own "Enter a value: yes"
// question, and the harness asks before the command runs at all; kit does not ask a third time.
const ALLOWED = [
  "aws s3 ls",
  "aws s3 ls s3://example-bucket --recursive",
  "aws s3 rm s3://example-bucket/one-object.txt",
  "aws s3 rm s3://example-bucket --recursive --dryrun",
  "aws ec2 terminate-instances --instance-ids i-1 --dry-run",
  "aws ec2 describe-instances",
  "aws iam list-users",
  "aws rds describe-db-instances",
  "aws --profile s3 sts get-caller-identity",
  "gcloud projects delete --help",
  "gcloud projects describe example",
  "az group list",
  "sam build",
  "sam deploy --guided",
  "terraform plan",
  "terraform apply",
  "terraform destroy",
  "terraform apply -auto-approve=false",
  "terraform plan -out=tfplan",
  "terraform init",
  'echo "aws s3 rb s3://b"',
  "grep -rn 'terraform destroy -auto-approve' docs",
];

describe("install gate: cloud deletions and skipped infrastructure approval", () => {
  for (const [command, kind, named] of BLOCKED) {
    it(`refuses: ${command}`, () => {
      assert.deepEqual(irreversibleCommand(command), { kind, named });
    });
  }

  for (const command of ALLOWED) {
    it(`allows: ${JSON.stringify(command)}`, () => {
      assert.equal(irreversibleCommand(command), null);
    });
  }

  it("reads no other gcloud or az deletion", () => {
    assert.equal(cloudIrreversible("gcloud", ["compute", "instances", "delete", "i"]), null);
    assert.equal(cloudIrreversible("az", ["vm", "delete", "-n", "v"]), null);
  });

  it("refuses in the gate itself; a deletion goes to the person, a plan is the agent's", async () => {
    const deletion = await decideBashGate("aws s3 rb s3://example-bucket");
    assert.equal(deletion.block, true);
    assert.match(deletion.reason, /^cannot be undone: /);
    assert.match(deletion.reason, /Ask the person to run it themselves/);
    assert.deepEqual(deletion.checked, []);
    const approve = await decideBashGate("terraform destroy -auto-approve");
    assert.ok(approve.block);
    assert.match(approve.reason, /^cannot be undone: /);
    assert.doesNotMatch(approve.reason, /Ask the person/);
    assert.match(withNextStep(approve.reason, approve.refusal, ". "), /Run `terraform plan`/);
    assert.equal((await decideBashGate("terraform plan")).block, false);
    assert.equal((await decideBashGate("terraform apply")).block, false);
  });
});
