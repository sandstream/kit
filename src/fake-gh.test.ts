import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { delimiter, join } from "node:path";
import { propagate } from "./secrets-propagate.js";
import { installFakeGh, withFakeGh } from "./fake-gh.test-support.js";

describe("fake gh test support", () => {
  it(
    "catches a github propagation before it can reach the real CLI",
    { skip: process.platform === "win32" },
    async () => {
      const gh = installFakeGh();
      try {
        const [result] = await propagate("FAKE_GH_PROBE", "not-a-secret", ["github"]);
        assert.equal(result.ok, false);
        assert.deepEqual(gh.calls(), ["secret set FAKE_GH_PROBE"]);
      } finally {
        gh.restore();
      }
    },
  );

  it("restores PATH after the wrapped call, including when it throws", async () => {
    const before = process.env.PATH;
    await assert.rejects(
      withFakeGh(async () => {
        assert.notEqual(process.env.PATH, before);
        throw new Error("boom");
      }),
      /boom/,
    );
    assert.equal(process.env.PATH, before);
  });

  it(
    "removes its directory while gh.exe is still running for a moment",
    { skip: process.platform !== "win32" && "only Windows locks a running executable" },
    async () => {
      const gh = installFakeGh();
      const dir = process.env.PATH!.split(delimiter)[0]!;
      const child = spawn(join(dir, "gh.exe"), ["-e", "setTimeout(() => {}, 500)"], {
        stdio: "ignore",
      });
      const exited = once(child, "exit");
      await once(child, "spawn");
      gh.restore();
      assert.equal(existsSync(dir), false);
      await exited;
    },
  );
});
