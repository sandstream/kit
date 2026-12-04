/**
 * The advice `kit agent-plugins` gives, from a fixture home (enabled plugins, one catalog) and a
 * fixture project. A plugin is suggested off only when kit has signals for it and none is present;
 * one is suggested for a look only when it is in a catalog, not on, and a signal is present.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { applyPluginsOff, pluginAdvice, pluginAdviceRow } from "./agent-plugin-suggest.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const M = "claude-plugins-official";
function write(base: string, files: Record<string, string>): void {
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(base, path)), { recursive: true });
    writeFileSync(join(base, path), body);
  }
}
function fixture() {
  const home = mkdtempSync(join(tmpdir(), "kit-plugin-advice-home-"));
  const root = mkdtempSync(join(tmpdir(), "kit-plugin-advice-root-"));
  const installed: Record<string, unknown[]> = {};
  const files: Record<string, string> = {};
  for (const name of ["vercel", "typescript-lsp", "superpowers"]) {
    const dir = join(home, ".claude", "plugins", "cache", M, name, "1.0.0");
    installed[`${name}@${M}`] = [{ scope: "user", installPath: dir, version: "1.0.0" }];
    files[join(".claude", "plugins", "cache", M, name, "1.0.0", ".claude-plugin", "plugin.json")] =
      JSON.stringify({ name });
  }
  write(home, {
    ...files,
    ".claude/settings.json": JSON.stringify({ enabledPlugins: {} }),
    ".claude/plugins/installed_plugins.json": JSON.stringify({ plugins: installed }),
    [`.claude/plugins/marketplaces/${M}/.claude-plugin/marketplace.json`]: JSON.stringify({
      name: M,
      plugins: [
        { name: "swift-lsp", source: "./plugins/swift-lsp" },
        { name: "stripe", source: { source: "url", url: "https://example.invalid/stripe.git" } },
        { name: "supabase", source: "./plugins/supabase" },
      ],
    }),
  });
  write(root, {
    "src/a.ts": "",
    "Sources/App.swift": "",
    "package.json": JSON.stringify({ dependencies: { stripe: "1" } }),
  });
  return { home, root };
}

describe("pluginAdvice", () => {
  it("suggests off, worth a look, used and unjudged, with how to triage", () => {
    const { home, root } = fixture();
    try {
      const a = pluginAdvice(root, home, {});
      assert.deepEqual(
        a.off.map((o) => o.id),
        [`vercel@${M}`],
      );
      assert.deepEqual(
        a.used.map((u) => u.id),
        [`typescript-lsp@${M}`],
      );
      assert.deepEqual(a.unjudged, [`superpowers@${M}`]);
      // In the order of the signal table: swift-lsp, then stripe.
      const swift = join(home, ".claude", "plugins", "marketplaces", M, "plugins", "swift-lsp");
      assert.deepEqual(
        a.look.map((l) => [l.id, l.because, l.triage]),
        [
          [`swift-lsp@${M}`, "*.swift files", `kit triage skill '${swift}'`],
          [`stripe@${M}`, "npm stripe", "kit triage repo https://example.invalid/stripe.git"],
        ],
      );
      assert.ok(!a.look.some((l) => l.id === `supabase@${M}`), "no signal: not suggested");
      assert.deepEqual(a.catalogs, [M]);
    } finally {
      rmTemp(home);
      rmTemp(root);
    }
  });

  it("follows the project's own settings: a plugin it turned off is neither off nor used", () => {
    const { home, root } = fixture();
    try {
      write(root, {
        ".claude/settings.local.json": JSON.stringify({
          enabledPlugins: { [`vercel@${M}`]: false },
        }),
      });
      const a = pluginAdvice(root, home, {});
      assert.deepEqual(a.off, []);
    } finally {
      rmTemp(home);
      rmTemp(root);
    }
  });
});

describe("applyPluginsOff", () => {
  it("adds the flags and keeps every other setting", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-plugin-apply-"));
    try {
      write(root, {
        ".claude/settings.local.json": JSON.stringify({
          permissions: { allow: ["Bash(ls)"] },
          enabledPlugins: { "keep@x": true },
        }),
      });
      const r = applyPluginsOff(root, [`vercel@${M}`]);
      assert.equal(r.error, undefined);
      const s = JSON.parse(readFileSync(join(root, ".claude", "settings.local.json"), "utf8"));
      assert.deepEqual(s.permissions, { allow: ["Bash(ls)"] });
      assert.deepEqual(s.enabledPlugins, { "keep@x": true, [`vercel@${M}`]: false });
    } finally {
      rmTemp(root);
    }
  });

  it("refuses a settings file that is not a JSON object, and leaves it as it was", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-plugin-apply-bad-"));
    try {
      write(root, { ".claude/settings.local.json": "{ not json" });
      assert.equal(applyPluginsOff(root, [`vercel@${M}`]).error, "is not valid JSON");
      assert.equal(
        readFileSync(join(root, ".claude", "settings.local.json"), "utf8"),
        "{ not json",
      );
    } finally {
      rmTemp(root);
    }
  });
});

describe("pluginAdviceRow", () => {
  it("warns low with the plugins to turn off and what is worth a look; never fails", () => {
    const { home, root } = fixture();
    try {
      const row = pluginAdviceRow(root, home, {});
      assert.equal(row.status, "warn");
      assert.equal(row.severity, "low");
      assert.match(
        row.detail,
        /1 plugin\(s\) on that nothing here uses: vercel@claude-plugins-official/,
      );
      assert.match(
        row.detail,
        /worth a look: swift-lsp@claude-plugins-official \(\*\.swift files\)/,
      );
      assert.match(row.suggestion ?? "", /kit agent-plugins --apply/);
    } finally {
      rmTemp(home);
      rmTemp(root);
    }
  });
});
