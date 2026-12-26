import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { irreversibleCommand } from "./install-gate-irreversible.js";

const KEY = "creates a long-lived cloud key";
const GRANT = "changes who can access the cloud account";
const BIND = "gcloud projects add-iam-policy-binding p --member user:a@other.example";
const ATTACH = "aws iam attach-user-policy --user-name x --policy-arn";
const AZ = "az role assignment create --assignee x";

const REFUSED: Array<[string, string]> = [
  ["aws iam create-access-key --user-name ci", KEY],
  ["aws --profile prod iam create-access-key", KEY],
  ["aws iam create-login-profile --user-name x --password p", KEY],
  ["gcloud iam service-accounts keys create k.json --iam-account a@p.iam", KEY],
  ["gcloud --project p beta iam service-accounts keys create k.json", KEY],
  ["az ad sp create-for-rbac --name ci", KEY],
  ["az ad app credential reset --id x", KEY],
  ["aws iam create-user --user-name x", GRANT],
  [`${ATTACH} arn:aws:iam::aws:policy/AdministratorAccess`, GRANT],
  [`${ATTACH}=arn:aws:iam::aws:policy/IAMFullAccess`, GRANT],
  [`${ATTACH} "$ARN"`, GRANT],
  [
    `aws iam put-role-policy --role-name r --policy-name p --policy-document '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'`,
    GRANT,
  ],
  [`${BIND} --role roles/owner`, GRANT],
  [`${BIND} --role=roles/owner`, GRANT],
  [`${BIND} --role "$ROLE"`, GRANT],
  [
    "gcloud resource-manager folders add-iam-policy-binding 1 --member x --role roles/resourcemanager.folderAdmin",
    GRANT,
  ],
  ["gcloud organizations set-iam-policy 1 policy.json", GRANT],
  [`${AZ} --role Owner`, GRANT],
  [`${AZ} --role "User Access Administrator"`, GRANT],
  [`${AZ} --role 8e3af657-a8ff-443c-a75c-2fe8c4bcb635`, GRANT],
  ["sudo -E bash -c 'aws iam create-access-key'", KEY],
  ["K=$(aws iam create-access-key --user-name ci)", KEY],
];

const ALLOWED = [
  "aws iam list-access-keys",
  "aws iam create-access-key help",
  "aws iam delete-access-key --access-key-id x",
  "aws sts assume-role --role-arn r --role-session-name s",
  `${ATTACH} arn:aws:iam::aws:policy/ReadOnlyAccess`,
  `aws iam put-role-policy --role-name r --policy-name p --policy-document '{"Statement":[{"Action":"s3:GetObject"}]}'`,
  "gcloud iam service-accounts keys list --iam-account a@p.iam",
  "gcloud projects get-iam-policy p",
  `${BIND} --role roles/viewer`,
  "gcloud projects add-iam-policy-binding --help",
  "az role assignment list",
  `${AZ} --role Reader`,
  "az ad sp list",
  "grep -rn 'aws iam create-access-key' docs",
];

describe("install gate: long-lived cloud keys and administrator grants", () => {
  for (const [command, kind] of REFUSED) {
    it(`refuses: ${command}`, () => assert.equal(irreversibleCommand(command)?.kind, kind));
  }
  for (const command of ALLOWED) {
    it(`allows: ${command}`, () => assert.equal(irreversibleCommand(command), null));
  }

  it("asks for the person and does not call a key final", async () => {
    const verdict = await decideBashGate("aws iam create-access-key --user-name ci");
    assert.ok(verdict.block);
    assert.match(verdict.reason, /^leaves the machine: .*Ask the person to run it themselves/);
    assert.doesNotMatch(verdict.reason, /cannot be undone/);
  });
});
