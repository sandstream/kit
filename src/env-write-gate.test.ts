import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isEnvFile, decideEnvWriteGate, extractWriteFromHookPayload } from "./env-write-gate.js";

// A realistic AWS access key id + secret (fake values, valid shapes) that kit's
// SECRET_PATTERNS match — the same detector `kit check`'s plaintext scan uses.
const AWS_LINE = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
const GH_LINE = "GITHUB_TOKEN=ghp_16C7e42F292c6912E7710c838347Ae178B4a1234";

describe("env-write-gate — isEnvFile", () => {
  it("matches real env files anywhere in the tree", () => {
    for (const p of [".env", ".env.local", ".env.production", ".envrc", "apps/web/.env"]) {
      assert.equal(isEnvFile(p), true, p);
    }
  });
  it("exempts template/example variants and non-env files", () => {
    for (const p of [
      ".env.example",
      ".env.sample",
      ".env.template",
      ".env.dist",
      "src/index.ts",
      "environment.ts",
      "README.md",
    ]) {
      assert.equal(isEnvFile(p), false, p);
    }
  });
});

describe("env-write-gate — decideEnvWriteGate", () => {
  it("BLOCKS a secret-pattern hit written to a real env file", () => {
    const v = decideEnvWriteGate("/repo/.env", `${AWS_LINE}\n${GH_LINE}\n`);
    assert.equal(v.block, true);
    assert.match(v.reason ?? "", /\.env/);
  });
  it("allows placeholders and empty values in env files", () => {
    const v = decideEnvWriteGate(
      "/repo/.env.local",
      "API_KEY=\nDATABASE_URL=changeme\nDEBUG=true\n",
    );
    assert.equal(v.block, false);
  });
  it("BLOCKS a real key in a template, and allows what people write for one", () => {
    const template = (text: string) => decideEnvWriteGate("/repo/.env.example", text).block;
    assert.equal(template(GH_LINE), true);
    const key = "Zk3".repeat(3) + "Qw7Rt5Yp9Ls2";
    assert.equal(template(`STRIPE_KEY="sk_live_${key}"`), true);
    const pem = (body: string) =>
      `KEY="-----BEGIN ${"PRIVATE"} KEY-----\\n${body}\\n-----END PRIVATE KEY-----"`;
    assert.equal(template(pem("MIIEvQIBADANBgkqhkiG9w0BAQEF".repeat(3))), true);
    for (const text of [
      pem("your-private-key"),
      `STRIPE_PUBLIC_KEY=pk_live_${key}`,
      "OPENAI_API_KEY=sk-proj-your-key-goes-here-please",
      `STRIPE_KEY=sk_test_${"x".repeat(24)}`,
      `AWS_ACCESS_KEY_ID=${"AKIA"}IOSFODNN7EXAMPLE`,
      "DATABASE_URL=postgres://app:password@localhost:5432/app",
      "JWT_SECRET=super-secret-jwt-token-with-at-least-32-characters-long",
      "SESSION_KEY=9f86d081884c7d659a2feaa0c55ad015",
    ])
      assert.equal(template(text), false, text);
  });
  it("never blocks non-env files even with secret-shaped content", () => {
    assert.equal(decideEnvWriteGate("/repo/src/fixture.test.ts", AWS_LINE).block, false);
  });
  it("allows empty/missing input", () => {
    assert.equal(decideEnvWriteGate("", AWS_LINE).block, false);
    assert.equal(decideEnvWriteGate("/repo/.env", "").block, false);
  });
});

describe("env-write-gate — extractWriteFromHookPayload", () => {
  it("extracts Write payloads (file_path + content)", () => {
    const w = extractWriteFromHookPayload({
      tool_name: "Write",
      tool_input: { file_path: "/repo/.env", content: AWS_LINE },
    });
    assert.deepEqual(w, { filePath: "/repo/.env", text: AWS_LINE });
  });
  it("extracts Edit payloads (new_string) and MultiEdit edits[]", () => {
    const edit = extractWriteFromHookPayload({
      tool_input: { file_path: "/repo/.env", new_string: GH_LINE },
    });
    assert.equal(edit?.text, GH_LINE);
    const multi = extractWriteFromHookPayload({
      tool_input: {
        file_path: "/repo/.env",
        edits: [{ new_string: "A=1" }, { new_string: GH_LINE }],
      },
    });
    assert.ok(multi?.text.includes(GH_LINE));
  });
  it("returns null for non-write payloads (→ allow)", () => {
    assert.equal(extractWriteFromHookPayload({ tool_input: { command: "ls" } }), null);
    assert.equal(extractWriteFromHookPayload({}), null);
    assert.equal(extractWriteFromHookPayload(null), null);
    // a Read of an env file has file_path but writes no text → allow
    assert.equal(extractWriteFromHookPayload({ tool_input: { file_path: "/repo/.env" } }), null);
  });
});
