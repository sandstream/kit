import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAgentAudit } from "./agent-audit.js";
import {
  marketplaceSource,
  projectPluginRow,
  projectPluginRows,
  projectPluginSettings,
} from "./agent-audit-project-plugins.js";
import { NOT_COVERED } from "./agent-rule-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// The committed .claude/settings.json of trailhq/coffeehouse, as measured.
const COFFEEHOUSE = JSON.stringify(
  {
    extraKnownMarketplaces: {
      coffeehouse: { source: { source: "github", repo: "trailhq/coffeehouse" } },
    },
    enabledPlugins: { "coffeehouse@coffeehouse": true },
  },
  null,
  2,
);

function project(t: { after(fn: () => void): void }, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-project-plugins-"));
  t.after(() => rmTemp(dir));
  for (const [rel, body] of Object.entries(files)) {
    const path = join(dir, ...rel.split("/"));
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, body);
  }
  return dir;
}

const pluginRows = (dir: string) =>
  runAgentAudit(dir).filter((r) => r.name.startsWith("committed Claude Code project settings"));

describe("agent-audit: committed project plugin settings", () => {
  it("warns on the coffeehouse settings: a plugin from a marketplace the same file adds", (t) => {
    const dir = project(t, { ".claude/settings.json": COFFEEHOUSE });
    const all = runAgentAudit(dir);
    assert.ok(!all.some((r) => r.name === "agent-audit" && r.status === "pass"));
    const rows = pluginRows(dir);
    assert.equal(rows.length, 1);
    const [row] = rows;
    assert.equal(row.status, "warn");
    assert.equal(row.severity, "medium");
    assert.match(row.detail, /adds marketplace coffeehouse \(github:trailhq\/coffeehouse\)/);
    assert.match(row.detail, /enables plugin coffeehouse@coffeehouse \(from marketplace/);
    assert.match(row.detail, /everyone who opens the repository/);
    assert.match(row.detail, /strongest form/);
    assert.match(row.detail, /other harnesses' project plugin settings are not read/);
    assert.deepEqual(
      row.findingSources?.map((f) => f.evidence),
      [3, 11].map((line) => ({
        status: "located",
        locations: [
          { file: ".claude/settings.json", line, pattern: "agent-project-plugin-setting" },
        ],
      })),
    );
  });

  it("does not warn when the keys are only in the personal settings.local.json", (t) => {
    const dir = project(t, {
      ".claude/settings.json": JSON.stringify({ permissions: { allow: [] } }),
      ".claude/settings.local.json": COFFEEHOUSE,
    });
    assert.deepEqual(pluginRows(dir), []);
    assert.ok(runAgentAudit(dir).some((r) => r.name === "agent-audit" && r.status === "pass"));
  });

  it("does not warn on a project without the keys, or with plugins only turned off", (t) => {
    const plain = project(t, { ".claude/settings.json": "{}" });
    assert.deepEqual(pluginRows(plain), []);
    const off = project(t, {
      ".claude/settings.json": JSON.stringify({ enabledPlugins: { "x@official": false } }),
    });
    assert.deepEqual(pluginRows(off), []);
  });

  it("reads a nested project's shared settings", (t) => {
    const dir = project(t, { "apps/web/.claude/settings.json": COFFEEHOUSE });
    const rows = projectPluginRows(dir, ["apps/web"]);
    assert.equal(rows.length, 1);
    assert.match(rows[0].name, /apps\/web\/\.claude\/settings\.json/);
  });
});

describe("projectPluginRow", () => {
  it("a plugin from another marketplace is a low warning without the strongest-form text", () => {
    const row = projectPluginRow(
      ".claude/settings.json",
      JSON.stringify({ enabledPlugins: { "lint@claude-plugins-official": true } }),
    );
    assert.equal(row?.severity, "low");
    assert.match(row?.detail ?? "", /enables plugin lint@claude-plugins-official\./);
    assert.doesNotMatch(row?.detail ?? "", /strongest form/);
  });

  it("gives no row for text that is not JSON", () => {
    assert.equal(projectPluginRow(".claude/settings.json", "{ not json"), null);
  });
});

describe("projectPluginSettings / marketplaceSource", () => {
  it("names each marketplace's source and keeps only plugins set to true", () => {
    const s = projectPluginSettings(
      JSON.stringify({
        extraKnownMarketplaces: {
          a: { source: { source: "git", url: "https://example.test/a.git" } },
          b: { source: { source: "directory", path: "./plugins" } },
          c: {},
        },
        enabledPlugins: { "x@a": true, "y@b": false, "z@c": "yes" },
      }),
    );
    assert.deepEqual(s.marketplaces, [
      { name: "a", source: "git:https://example.test/a.git" },
      { name: "b", source: "directory:./plugins" },
      { name: "c", source: "unknown source" },
    ]);
    assert.deepEqual(s.plugins, ["x@a"]);
    assert.equal(marketplaceSource({ source: "github" }), "github");
  });
});

describe("agent rule ledger: not covered", () => {
  it("names Grok Build, whose config kit does not read", () => {
    assert.ok(NOT_COVERED.includes("Grok Build"));
  });
});
