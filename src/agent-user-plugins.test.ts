/** Which user-level plugins count as enabled, read from each agent's own records. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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

  it("leaves out a Claude Code plugin the project turns off, as Claude Code does", () => {
    // kit-public's .claude/settings.local.json turns off posthog, sentry and vercel, yet kit check
    // there reported about 440 rows from them as "loaded into every agent session on this machine".
    // Claude Code reads enabledPlugins from user, project and local settings; the later one wins.
    const home = installedHome();
    const project = mkdtempSync(join(tmpdir(), "kit-plugins-project-"));
    const settings = (name: string, enabled: boolean) => {
      mkdirSync(join(project, ".claude"), { recursive: true });
      writeFileSync(
        join(project, ".claude", name),
        JSON.stringify({ enabledPlugins: { "vendorx@official": enabled } }),
      );
    };
    const claude = () =>
      userPlugins(home, {}, join(home, ".codex"), project)
        .plugins.filter((p) => p.harness === "Claude Code")
        .map((p) => p.id);
    try {
      assert.deepEqual(claude(), ["vendorx@official"]);
      settings("settings.json", false);
      assert.deepEqual(claude(), [], "the shared project settings turn it off");
      settings("settings.local.json", true);
      assert.deepEqual(claude(), ["vendorx@official"], "local settings win over project settings");
      settings("settings.local.json", false);
      settings("settings.json", true);
      assert.deepEqual(claude(), [], "local settings turn it off");
      assert.deepEqual(
        userPlugins(home, {}, join(home, ".codex")).plugins.map((p) => p.id),
        ["vendorx@official", "vendorx@vendorx"],
        "without a project, only the user's own settings count",
      );
    } finally {
      rmTemp(home);
      rmTemp(project);
    }
  });
});
