import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { findSecrets, redactSecrets } from "./redactSecrets.js";

// kit-research `visa-vulnerability-agentic-harness-vs-kit`: a detection playbook's SKILL.md wrote
// `SECRET_KEY = '...literal...'` as the shape to look for, and `kit check` failed it CRITICAL with
// "rotate the credential". A `url-credentials` password of `<password>` was already a placeholder.
describe("keyed-secret detection skips a placeholder value", () => {
  const keyed = (input: string) => findSecrets(input).some((f) => f.label === "keyed-secret");

  it("does not flag an elided word or a word in angle brackets", () => {
    for (const input of [
      "- Django settings.py: SECRET_KEY = '...literal...', DATABASES password literal,",
      'SECRET_KEY = "…your secret here…"',
      "api_key: '<your key>'",
      'DB_PASSWORD="<db_password>"',
    ])
      assert.equal(keyed(input), false, input);
  });

  it("still flags a value that holds digits or symbols inside the marks", () => {
    for (const input of [
      "SECRET_KEY = '...a1b2c3d4e5f6g7h8...'",
      "api_key: '<a1b2c3d4e5f6g7h8>'",
      "password: '<key>hunter22abc'",
      "password = '...literal...extra'",
    ])
      assert.equal(keyed(input), true, input);
  });

  it("redaction still masks the placeholder", () => {
    assert.equal(redactSecrets("api_key: '<your key>'"), "api_key: '[REDACTED]'");
  });
});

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
