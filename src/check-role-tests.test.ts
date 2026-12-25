/** Sign-in and routes, but no test that anyone is refused (kit-research semgrep-realvuln-measured-vs-kit). */
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { checkRoleTests } from "./check-role-tests.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const APP = {
  "package.json": JSON.stringify({ dependencies: { express: "5.0.0", passport: "0.7.0" } }),
  "src/app.js":
    'import express from "express";\nconst app = express();\napp.get("/invoice/:id", (q, r) => r.json({}));\n',
};

describe("access-control tests", () => {
  let root = "";
  const check = async (files: Record<string, string>) => {
    root = mkdtempSync(join(tmpdir(), "kit-role-tests-"));
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), text);
    }
    return checkRoleTests(root);
  };
  afterEach(() => rmTemp(root));

  it("warns, low, when nobody tests a refusal", async () => {
    const only200 = { "test/app.test.js": "expect(res.status).toBe(200);\n" };
    const [row] = await check({ ...APP, ...only200 });
    assert.equal(row?.status, "warn");
    assert.equal(row?.severity, "low");
    assert.match(row!.detail, /1 route\(s\).*GET \/invoice\/:id.*passport.*no test/);
    assert.match(row!.suggestion ?? "", /kit monkey-test init/);
  });

  it("passes on a test that expects a refusal, and says what that leaves open", async () => {
    const [row] = await check({ ...APP, "test/authz.test.js": "expect(res.status).toBe(403);\n" });
    assert.equal(row?.status, "pass");
    assert.match(row!.detail, /test\/authz\.test\.js.*not known/);
  });

  it("counts a role matrix only when a person has reviewed it", async () => {
    const matrix = (configured: boolean) => ({
      ".kit/monkey-test/role-matrix.json": JSON.stringify({
        configured,
        roles: [{ id: "public" }, { id: "customer" }],
      }),
    });
    assert.equal((await check({ ...APP, ...matrix(true) }))[0]?.status, "pass");
    rmTemp(root);
    assert.equal((await check({ ...APP, ...matrix(false) }))[0]?.status, "warn");
  });

  it("has no row without sign-in, or without a route where it matters who asks", async () => {
    const noAuth = { ...APP, "package.json": '{"dependencies":{"express":"5.0.0"}}' };
    assert.deepEqual(await check(noAuth), []);
    rmTemp(root);
    const open = APP["src/app.js"].replace("/invoice/:id", "/about");
    assert.deepEqual(await check({ ...APP, "src/app.js": open }), []);
  });
});
