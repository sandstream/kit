import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { vaultReadCommand } from "./vault-read-commands.js";

const read = (line: string) => {
  const [tool, ...args] = line.split(" ");
  return vaultReadCommand(tool!, args);
};
const PRINTS: [string, string][] = [
  ["op read op://v/i/password", "op read"],
  ["op item get x --fields password --reveal", "op item get"],
  ["op item get x --format=json", "op item get"],
  ["op inject -i t.tpl", "op inject"],
  ["vault kv get -field=password secret/app", "vault kv get"],
  ["bao read database/creds/app", "bao read"],
  ["infisical secrets get DB --plain", "infisical secrets get"],
  ["infisical secrets", "infisical secrets"],
  ["infisical export --format=dotenv", "infisical export"],
  ["doppler secrets get DB --plain", "doppler secrets get"],
  ["doppler secrets", "doppler secrets"],
  ["doppler secrets download --no-file", "doppler secrets download --no-file"],
  ["bw get password github", "bw get password"],
  ["ksm secret get ABC --unmask", "ksm secret get"],
  ["ksm secret get ABC --json", "ksm secret get"],
  ["ksm secret notation keeper://ABC/field/password", "ksm secret notation"],
  ["keeper get ABC --unmask", "keeper get --unmask"],
  ["keeper find-password ABC", "keeper find-password"],
  [
    "aws --profile p secretsmanager get-secret-value --secret-id x",
    "aws secretsmanager get-secret-value",
  ],
  ["aws ssm get-parameter --name x --with-decryption", "aws ssm get-parameter --with-decryption"],
  ["gcloud secrets versions access latest --secret=x", "gcloud secrets versions access"],
  ["az keyvault secret show --name x --query value", "az keyvault secret show"],
  ["gopass show web/site", "gopass show"],
  ["security find-generic-password -s x -w", "security find-generic-password -w"],
];
const QUIET = [
  "op item get x",
  "op read op://v/i/key -o key.pem",
  "op run -- npm start",
  "op whoami",
  "vault kv list secret/",
  "vault read sys/health",
  "vault kv metadata get secret/app",
  "infisical run -- npm start",
  "doppler secrets --only-names",
  "doppler secrets download",
  "ksm secret get ABC",
  "ksm secret list",
  "keeper find-password ABC --output clipboard",
  "aws secretsmanager get-secret-value --secret-id x --query ARN",
  "aws ssm get-parameter --name x",
  "gcloud secrets list",
  "pass show -c web/site",
  "security find-generic-password -s x",
  "op read --help",
  "git read x",
];

describe("vault commands that print a value", () => {
  for (const [line, named] of PRINTS) it(line, () => assert.equal(read(line), named));
  for (const line of QUIET) it(`not: ${line}`, () => assert.equal(read(line), null));
});
