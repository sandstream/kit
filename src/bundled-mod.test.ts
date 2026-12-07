import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  bundledMarketplaceDir,
  hasBundledMarketplace,
  LEGACY_MOD_ID,
  MOD_ID,
  modSteps,
  readModState,
  type ClaudeRunner,
  type ModState,
} from "./bundled-mod.js";

const root = join(import.meta.dirname, "..");
const json = (path: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(root, path), "utf8")) as Record<string, unknown>;

const state = (over: Partial<ModState>): ModState => ({
  claude: true,
  marketplace: null,
  installed: null,
  legacy: false,
  ...over,
});

const ok = (stdout: string) => ({ stdout, stderr: "", exitCode: 0, ok: true });

describe("bundled mod", () => {
  it("ships the mod at kit's own version, in a marketplace named kit", () => {
    const pkg = json("package.json");
    const plugin = json("plugins/kit-health/.claude-plugin/plugin.json");
    assert.equal(plugin.version, pkg.version, "plugin.json version follows package.json");
    const market = json("plugins/.claude-plugin/marketplace.json") as {
      name: string;
      plugins: { name: string; source: string }[];
    };
    assert.equal(`kit-health@${market.name}`, MOD_ID);
    assert.deepEqual(
      market.plugins.map((p) => [p.name, p.source]),
      [["kit-health", "./kit-health"]],
    );
    assert.ok((pkg.files as string[]).includes("plugins"), "npm publishes plugins/");
    assert.ok(hasBundledMarketplace(bundledMarketplaceDir()));
  });

  it("installs from the kit folder, replacing the copy from the mod's own repository", () => {
    assert.deepEqual(modSteps(state({ legacy: true }), "/k/plugins", "install"), [
      ["plugin", "marketplace", "add", "/k/plugins"],
      ["plugin", "install", MOD_ID, "--scope", "user"],
      ["plugin", "uninstall", LEGACY_MOD_ID],
    ]);
  });

  it("updates an installed mod, and moves a marketplace that points at another kit", () => {
    const here = state({ marketplace: "/k/plugins", installed: "7.9.0" });
    assert.deepEqual(modSteps(here, "/k/plugins", "update"), [
      ["plugin", "marketplace", "update", "kit"],
      ["plugin", "update", MOD_ID],
    ]);
    const moved = state({ marketplace: "/old/plugins", installed: "7.9.0" });
    assert.deepEqual(modSteps(moved, "/k/plugins", "update").slice(0, 2), [
      ["plugin", "marketplace", "remove", "kit"],
      ["plugin", "marketplace", "add", "/k/plugins"],
    ]);
  });

  it("never installs unasked, and does nothing without claude", () => {
    assert.deepEqual(modSteps(state({ legacy: true }), "/k/plugins", "update"), []);
    assert.deepEqual(modSteps(state({ claude: false }), "/k/plugins", "install"), []);
  });

  it("reads the installed version, the marketplace path and the legacy copy", async () => {
    const run: ClaudeRunner = async (args) =>
      args[1] === "marketplace"
        ? ok(JSON.stringify([{ name: "kit", source: "directory", path: "/k/plugins" }]))
        : ok(JSON.stringify([{ id: MOD_ID, version: "7.9.0" }, { id: LEGACY_MOD_ID }]));
    assert.deepEqual(await readModState(run), {
      claude: true,
      marketplace: "/k/plugins",
      installed: "7.9.0",
      legacy: true,
    });
    const missing: ClaudeRunner = async () => ({ ...ok(""), ok: false, exitCode: 1 });
    assert.equal((await readModState(missing)).claude, false);
    const garbled: ClaudeRunner = async () => ok("not json");
    assert.equal((await readModState(garbled)).claude, false);
  });
});
