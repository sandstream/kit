import { it } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createCliContractFixture } from "./cli-contract.test-support.js";
import { loadOrCreateIdentity } from "./identity.js";
import { resolveKeyStore } from "./keystore/index.js";
import { addPolicySigner } from "./policy-trust.js";
import { mintApprovalToken } from "./approval-tokens.js";

it("requires a trusted operator for a complete report and refuses partial or stale evidence", () => {
  const f = createCliContractFixture();
  const root = f.cwd;
  const old = process.env.KIT_IDENTITY_DIR;
  const dir = f.env.KIT_IDENTITY_DIR!;
  process.env.KIT_IDENTITY_DIR = dir;
  const report = join(root, "report.json");
  const config = join(root, ".kit.toml");
  function run(...args: string[]) {
    const child = f.run(["secrets", "rollout", ...args, "--json"]);
    const text = child.stdout + child.stderr;
    assert.doesNotMatch(text, /private-fixture/);
    return { code: child.status, out: child.stdout, text };
  }
  try {
    const initial =
      '[secrets.keys.API_KEY]\nsource = "vault"\nvault_path = "private-fixture"\nconsumers = ["cloud:prod","server:api","ci:deploy"]\n';
    writeFileSync(config, initial);
    assert.equal(run("start", "--read-only").code, 1);
    const start = run("start");
    assert.equal(start.code, 0, start.text);
    const { id } = JSON.parse(start.out);
    const view = run("plan", id, "--read-only");
    assert.equal(view.code, 0, view.text);
    const template = JSON.parse(view.out);
    assert.equal(template.keys[0].consumers.length, 3);
    const check = (action: string) => run(action, id, "--path", report);
    writeFileSync(report, JSON.stringify(template));
    const partial = check("verify");
    assert.equal(partial.code, 1, partial.text);
    assert.equal(JSON.parse(partial.out).approve, null);
    template.scopeReviewed = true;
    const k = template.keys[0];
    k.sourceChanged = k.oldRejected = k.issuedTokensChecked = true;
    for (const c of k.consumers) c.newAccepted = true;
    writeFileSync(report, JSON.stringify(template));
    const unsigned = check("close");
    assert.equal(unsigned.code, 1, unsigned.text);
    const { approve } = JSON.parse(unsigned.out);
    assert.match(approve, /^kit policy approve rollout-rotated-/);
    loadOrCreateIdentity();
    addPolicySigner(root, resolveKeyStore().store.publicKeyPem()!, "org");
    mintApprovalToken(approve.split(" ")[3], "rollout", 600, { root, dir });
    const signed = check("verify");
    assert.equal(signed.code, 0, signed.text);
    assert.equal(run("close", id, "--path", report, "--read-only").code, 1);
    writeFileSync(config, initial.replace("private-fixture", "different-store"));
    assert.equal(check("close").code, 1);
    writeFileSync(config, initial.replace("ci:deploy", "ci:other"));
    assert.equal(check("close").code, 1);
    writeFileSync(config, initial);
    const closed = check("close");
    assert.equal(closed.code, 0, closed.text);
    assert.deepEqual(JSON.parse(run().out), []);
    assert.match(readFileSync(join(root, ".kit-audit.jsonl"), "utf8"), /secrets.rollout.close/);
  } finally {
    if (old === undefined) delete process.env.KIT_IDENTITY_DIR;
    else process.env.KIT_IDENTITY_DIR = old;
    f.cleanup();
  }
});

it("rejects unknown deployment targets before a rotation or a standalone push", (t) => {
  const f = createCliContractFixture();
  t.after(() => f.cleanup());
  for (const args of [
    ["rotate", "DEMO", "--random", "--propagate", "github,typo"],
    ["rotate", "DEMO", "--random", "--propagate", "github", "--propagate", "vercel"],
    ["propagate", "DEMO", "--to", "github,typo", "--stdin"],
  ]) {
    const r = f.run(["secrets", ...args]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /invalid destination list|Specify one --propagate/);
  }
});
