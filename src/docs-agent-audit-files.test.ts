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
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { userMcpRows } from "./agent-audit-user-mcp.js";
import { unreadUserMcpConfigs } from "./agent-unread-surfaces.js";
import { pathsReadBy, projectRel, shownPath } from "./utils/harness-paths.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

it("lists each skill folder under its agent and scope in the feature reference", () => {
  const features = readFileSync(resolve(root, "docs", "FEATURES.md"), "utf8");
  const section = features.split("### Skill folders in the audit")[1]?.split(/^#/m)[0] ?? "";
  const documented = section.split("\n").flatMap((line) => {
    const [, agent, project, user] = line.split("|").map((cell) => cell.trim());
    if (!agent || !project || !user) return [];
    return [project, user].flatMap((cell, index) =>
      [...cell.matchAll(/`([^`]+)`/g)].map(([, path]) => [
        agent,
        index === 0 ? "project" : "user",
        path,
      ]),
    );
  });
  const expected = pathsReadBy("skill-posture", { surface: "skills" }).map((entry) => [
    entry.harness,
    entry.base === "project" ? "project" : "user",
    shownPath(entry, "$CODEX_HOME"),
  ]);
  assert.deepEqual(documented.sort(), expected.sort());
  assert.doesNotMatch(
    features,
    /Project skill folders other harnesses load and the audit does not read/,
  );
});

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

/**
 * Footnote 3 said `~/.claude.json` and `$CODEX_HOME/config.toml` `[mcp_servers]` were read by no
 * kit surface after `kit agent-audit` had started reading both (src/agent-audit-user-mcp.ts,
 * kit-research `mitos-vs-kit`). The claim follows the code: read there, never named as unread.
 */
describe("docs/FEATURES.md says kit agent-audit reads the user-level MCP configs", () => {
  it("matches the code: both are read and neither is named unread", () => {
    const home = mkdtempSync(join(tmpdir(), "kit-docs-user-mcp-"));
    try {
      const claude = join(home, ".claude.json");
      const codex = join(home, ".codex", "config.toml");
      mkdirSync(dirname(codex), { recursive: true });
      writeFileSync(claude, JSON.stringify({ mcpServers: { a: { command: "a" } } }));
      writeFileSync(codex, '[mcp_servers.b]\ncommand = "b"\n');
      const rows = userMcpRows({
        root: join(home, "project"),
        home,
        claude: { file: claude, shown: "~/.claude.json" },
        codex: { file: codex, shown: "~/.codex/config.toml" },
        atHomeClaude: false,
        skipCodex: false,
      });
      const names = rows.map((r) => r.name).join("\n");
      assert.match(names, /~\/\.claude\.json mcpServers/);
      assert.match(names, /~\/\.codex\/config\.toml \[mcp_servers\]/);
      assert.deepEqual(unreadUserMcpConfigs(home, {}), []);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
    const features = readFileSync(resolve(root, "docs", "FEATURES.md"), "utf8");
    assert.doesNotMatch(features, /MCP configs whose servers no kit surface reads/);
    assert.match(
      features,
      /user-level MCP configs Claude Code and Codex start at every session are read/,
    );
  });
});
