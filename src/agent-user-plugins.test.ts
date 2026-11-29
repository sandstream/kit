/** Which user-level plugins count as enabled, read from each agent's own records. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { userPlugins } from "./agent-user-plugins.js";
import { installedHome } from "./agent-user-plugins.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("userPlugins", () => {
  it("finds the plugin enabled in each agent", () => {
    const home = installedHome();
    try {
      const { plugins, marketplaces } = userPlugins(home, {}, join(home, ".codex"));
      assert.deepEqual(
        plugins.map((p) => `${p.harness} ${p.id}`),
        ["Claude Code vendorx@official", "Codex vendorx@vendorx"],
      );
      assert.deepEqual(marketplaces, ["vendorx"]);
    } finally {
      rmTemp(home);
    }
  });
});
