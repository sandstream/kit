/**
 * docs/FEATURES.md ↔ the agent config files `kit agent-audit` reads.
 *
 * The per-agent support matrix said Gemini CLI had no config audit and named only Cursor's
 * `.cursor/mcp.json` after `kit agent-audit` had started reading `.gemini/settings.json` and
 * `.cursor/hooks.json`: the list in src/agent-audit.ts grew and the table did not. agent-audit
 * derives its config files from the harness table (src/utils/harness-paths.ts), so the test reads
 * them there.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { pathsReadBy, projectRel } from "./utils/harness-paths.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** The config files `kit agent-audit` reads: the table's project MCP and hook files. */
function auditedConfigFiles(): string[] {
  return pathsReadBy("agent-audit", {
    surface: ["mcp", "hooks"],
    base: "project",
    shape: "file",
  }).map(projectRel);
}

describe("docs/FEATURES.md names every agent config file kit agent-audit reads", () => {
  it("finds a plausible list in the table", () => {
    const files = auditedConfigFiles();
    assert.ok(files.length >= 10, `found ${files.length}`);
    assert.ok(files.includes(".claude/settings.json"));
    assert.ok(files.includes(".codex/config.toml"));
  });

  it("names each file in backticks", () => {
    const features = readFileSync(resolve(root, "docs", "FEATURES.md"), "utf8");
    const missing = auditedConfigFiles().filter((file) => !features.includes(`\`${file}\``));
    assert.deepEqual(missing, [], "name these in docs/FEATURES.md (footnote 3 of the agent table)");
  });
});
