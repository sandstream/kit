/** Which user-level plugins count as enabled, read from each agent's own records. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { userPlugins } from "./agent-user-plugins.js";
import { hooks, installedHome, write } from "./agent-user-plugins.test-support.js";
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
  it("leaves out a plugin installed only for another project", () => {
    // kit review flagged data-engineering and product-tracking-skills on a Mac where both were
    // installed with scope "local" for an old path of the project. Claude Code did not load them
    // there ("already disabled"), but the empty user-scope list sent kit to the cache instead.
    const home = installedHome();
    const other = join(home, ".claude", "plugins", "cache", "official", "localonly", "0.1.0");
    write(other, { "hooks/hooks.json": hooks("echo local") });
    const file = join(home, ".claude", "plugins", "installed_plugins.json");
    const records = JSON.parse(readFileSync(file, "utf8"));
    records.plugins["localonly@official"] = [
      {
        scope: "local",
        projectPath: join(home, "elsewhere"),
        installPath: other,
        version: "0.1.0",
      },
    ];
    writeFileSync(file, JSON.stringify(records));
    try {
      assert.deepEqual(
        userPlugins(home, {}, join(home, ".codex"), join(home, "here")).plugins.map((p) => p.id),
        ["vendorx@official", "vendorx@vendorx"],
      );
    } finally {
      rmTemp(home);
    }
  });
});
