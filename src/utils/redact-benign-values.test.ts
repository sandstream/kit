import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { findSecrets } from "./redactSecrets.js";

// kit-research `claude-playbook-newsletter-vs-kit`: 284 published agent files failed `kit agent-audit`
// on five lines, four of them these.
describe("text of a published agent collection that is no secret", () => {
  for (const line of [
    '"public_key": "MCowBQYDK2VwAyEA...",',
    "async def verify(credentials: HTTPAuthorizationCredentials = Depends(security)):",
    'key    = "infrastructure/terraform.tfstate"',
    'ENCRYPTION_KEY="/etc/backup/backup.key"',
    "mongodb://user:password@host",
    "redis://:password@host",
  ])
    it(`passes ${line}`, () => assert.deepEqual(findSecrets(line), []));

  for (const line of [
    '"private_key": "MCowBQYDK2VwAyEA...",',
    'key = "infrastructure/a8Kd92LsPq.tfstate"',
    'api_key = "infrastructure/terraform.tfstate"',
    'ENCRYPTION_KEY="/etc/a8Kd92LsPq/x.key"',
    "postgres://app:password@db.internal:5432/app",
    `mongodb://user:${["hunter2", "hunter2"].join("-")}@host`,
  ])
    it(`still flags ${line}`, () => assert.notDeepEqual(findSecrets(line), []));
});
