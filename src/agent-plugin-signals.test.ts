/** What a project holds, read against the plugin signal rows. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PLUGIN_SIGNALS, projectFacts, signalIn } from "./agent-plugin-signals.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-plugin-signals-"));
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), body);
  }
  return root;
}
const row = (name: string) => {
  const r = PLUGIN_SIGNALS.find((s) => s.id === `${name}@claude-plugins-official`);
  assert.ok(r, name);
  return r;
};

describe("plugin signals", () => {
  it("finds files, folder suffixes, npm scopes, Python names and extensions", () => {
    const root = project({
      "App.xcodeproj/project.pbxproj": "",
      "package.json": JSON.stringify({
        dependencies: { "@sentry/node": "1" },
        devDependencies: { expo: "1" },
      }),
      "requirements.txt": "Stripe==12.0\n",
      "src/main.swift": "",
      "supabase/config.toml": "",
    });
    try {
      const facts = projectFacts(root);
      assert.equal(signalIn(row("xcode"), facts), "App.xcodeproj");
      assert.equal(signalIn(row("sentry"), facts), "npm @sentry/node");
      assert.equal(signalIn(row("expo"), facts), "npm expo");
      assert.equal(signalIn(row("stripe"), facts), "pypi stripe");
      assert.equal(signalIn(row("swift-lsp"), facts), "*.swift files");
      assert.equal(signalIn(row("supabase"), facts), "supabase/config.toml");
      assert.equal(signalIn(row("vercel"), facts), null);
    } finally {
      rmTemp(root);
    }
  });

  it("does not count what sits in node_modules or a build folder", () => {
    const root = project({
      "node_modules/x/index.swift": "",
      "dist/out.tf": "",
      "package.json": "{}",
    });
    try {
      const facts = projectFacts(root);
      assert.equal(signalIn(row("swift-lsp"), facts), null);
      assert.equal(signalIn(row("terraform"), facts), null);
    } finally {
      rmTemp(root);
    }
  });

  it("reads a workspace package's dependencies", () => {
    const root = project({
      "package.json": JSON.stringify({ workspaces: ["packages/*"] }),
      "packages/web/package.json": JSON.stringify({ dependencies: { "posthog-js": "1" } }),
    });
    try {
      assert.equal(signalIn(row("posthog"), projectFacts(root)), "npm posthog-js");
    } finally {
      rmTemp(root);
    }
  });
});
