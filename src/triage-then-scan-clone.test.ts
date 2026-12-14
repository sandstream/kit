// `kit triage repo --then-scan` also runs `kit triage clone` on the checkout (ai-hulud-agent-config-worm-vs-kit).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { triageRepoThenScan } from "./triage-then-scan.js";
import { BOOT, PLANTED, commitAll, git, tree } from "./triage-clone.test-support.js";

function remote(t: { after(fn: () => void): void }, files: Record<string, string>) {
  const src = tree(t, files);
  git(src, ["init", "-q"]);
  commitAll(src, "init", "1765000000 +0000");
  const base = tree(t, {});
  const bare = join(base, "bare.git");
  git(base, ["clone", "-q", "--bare", src, bare]);
  const caller = join(base, "caller");
  mkdirSync(caller);
  return { url: pathToFileURL(bare).href, caller };
}

const run = (r: { url: string; caller: string }) =>
  triageRepoThenScan("acme/tool", {
    cwd: r.caller,
    cloneUrl: r.url,
    metadata: async () => true,
    scan: () => ({ exitCode: 0 }),
  });

describe("kit triage repo --then-scan: kit triage clone on the checkout", () => {
  it("runs it before the scan and fails the verdict on its warnings", async (t) => {
    const { receipt } = await run(remote(t, { ...PLANTED, [BOOT]: "" }));
    assert.deepEqual(receipt.ran.slice(-2), ["kit triage clone", "kit scan --strict"]);
    assert.equal(receipt.scan?.passed, true);
    assert.deepEqual(
      receipt.clone_check?.warnings.map((w) => w.signature),
      ["shared-script"],
    );
    assert.ok(receipt.clone_check?.surfaces.some((s) => s.file === ".vscode/tasks.json"));
    assert.equal(receipt.clone_check?.history.status, "shallow");
    assert.equal(receipt.passed, false);
  });
});
