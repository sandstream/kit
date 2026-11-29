import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  agentToolchainComponents,
  mcpServersFromConfig,
  discoverAgentToolchain,
  discoverPlugins,
  discoverProfileMcp,
} from "./agent-sbom.js";
import { toCycloneDX, toSpdx, type Component } from "./sbom.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("agentToolchainComponents", () => {
  it("maps skills / mcp-servers / plugins to components with generic purls + provenance", () => {
    const comps = agentToolchainComponents({
      skills: [{ name: "triage", version: "1.2.0", source: ".claude/skills/triage" }],
      mcpServers: [{ name: "github", source: "npx gh-mcp" }],
      plugins: [{ name: "acme" }],
    });
    const byName = Object.fromEntries(comps.map((c) => [c.name, c]));
    assert.equal(byName.triage.purl, "pkg:generic/skill/triage@1.2.0");
    assert.equal(byName.triage.type, "application");
    assert.equal(byName.triage.provenance, "skill: .claude/skills/triage");
    assert.equal(byName.github.purl, "pkg:generic/mcp-server/github@0.0.0"); // unversioned → 0.0.0
    assert.equal(byName.acme.purl, "pkg:generic/plugin/acme@0.0.0");
  });

  it("dedups by (kind,name,version) and is deterministically sorted", () => {
    const a = agentToolchainComponents({
      skills: [{ name: "x" }, { name: "x" }],
      plugins: [{ name: "a" }],
    });
    assert.equal(a.filter((c) => c.name === "x").length, 1);
    const purls = a.map((c) => c.purl);
    assert.deepEqual(purls, [...purls].sort());
  });

  it("drops nameless entries and returns [] for empty input", () => {
    assert.deepEqual(agentToolchainComponents({}), []);
    assert.deepEqual(agentToolchainComponents({ skills: [{ name: "  " }] }), []);
  });
});

describe("mcpServersFromConfig", () => {
  it("reads mcpServers with command/url as source", () => {
    const s = mcpServersFromConfig({
      mcpServers: {
        gh: { command: "npx", args: ["gh-mcp"] },
        remote: { url: "https://mcp.example.com" },
      },
    });
    const byName = Object.fromEntries(s.map((x) => [x.name, x]));
    assert.equal(byName.gh.source, "npx");
    assert.equal(byName.remote.source, "https://mcp.example.com");
  });
  it("also accepts the `servers` key and tolerates garbage", () => {
    assert.equal(mcpServersFromConfig({ servers: { a: {} } }).length, 1);
    assert.deepEqual(mcpServersFromConfig("nope"), []);
    assert.deepEqual(mcpServersFromConfig({ mcpServers: null }), []);
  });
});

describe("discoverPlugins", () => {
  it("reads kitPlugins from package.json and resolves installed versions", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-plugins-"));
    try {
      writeFileSync(
        join(dir, "package.json"),
        JSON.stringify({ kitPlugins: ["@acme/kit-railway", "kit-plugin-x"] }),
      );
      // one plugin installed (version resolvable), one not
      mkdirSync(join(dir, "node_modules/@acme/kit-railway"), { recursive: true });
      writeFileSync(
        join(dir, "node_modules/@acme/kit-railway/package.json"),
        JSON.stringify({ name: "@acme/kit-railway", version: "2.3.0" }),
      );
      const plugins = discoverPlugins(dir);
      const byName = Object.fromEntries(plugins.map((p) => [p.name, p]));
      assert.equal(byName["@acme/kit-railway"].version, "2.3.0");
      assert.equal(byName["@acme/kit-railway"].source, "package.json:kitPlugins");
      assert.equal(byName["kit-plugin-x"].version, undefined); // declared but not installed
    } finally {
      rmTemp(dir);
    }
  });

  it("returns [] when there is no package.json or no kitPlugins (never throws)", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-plugins-"));
    try {
      assert.deepEqual(discoverPlugins(dir), []);
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "p" }));
      assert.deepEqual(discoverPlugins(dir), []);
      writeFileSync(join(dir, "package.json"), "{ not json");
      assert.deepEqual(discoverPlugins(dir), []);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("SBOM emitters honor Component.type / purl (backward-compatible)", () => {
  const npm: Component = { name: "lodash", version: "4.17.21" };
  const skill: Component = {
    name: "triage",
    version: "1.0.0",
    type: "application",
    purl: "pkg:generic/skill/triage@1.0.0",
    provenance: "skill: .claude/skills/triage",
  };

  it("CycloneDX: npm stays library+pkg:npm; agent piece carries type+generic purl+provenance", () => {
    const doc = toCycloneDX([npm, skill]) as {
      components: {
        name: string;
        type: string;
        purl: string;
        properties?: { name: string; value: string }[];
      }[];
    };
    const lodash = doc.components.find((c) => c.name === "lodash");
    const triage = doc.components.find((c) => c.name === "triage");
    assert.ok(lodash && triage);
    assert.equal(lodash.type, "library");
    assert.equal(lodash.purl, "pkg:npm/lodash@4.17.21");
    assert.equal(lodash.properties, undefined); // no provenance on plain npm dep
    assert.equal(triage.type, "application");
    assert.equal(triage.purl, "pkg:generic/skill/triage@1.0.0");
    assert.deepEqual(triage.properties, [
      { name: "kit:provenance", value: "skill: .claude/skills/triage" },
    ]);
  });

  it("SPDX: externalRef purl respects the override", () => {
    const doc = toSpdx([skill]) as {
      packages: { externalRefs: { referenceLocator: string }[] }[];
    };
    assert.equal(
      doc.packages[0].externalRefs[0].referenceLocator,
      "pkg:generic/skill/triage@1.0.0",
    );
  });
});

describe("discoverAgentToolchain: Codex skills and MCP servers", () => {
  function write(root: string, rel: string, body: string): void {
    const full = join(root, ...rel.split("/"));
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, body);
  }

  it("reads .agents/skills, .codex/skills and [mcp_servers] in .codex/config.toml", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-agent-sbom-codex-"));
    try {
      const md = "---\nname: x\ndescription: d\n---\nbody\n";
      write(dir, ".claude/skills/pr-open/SKILL.md", md);
      write(dir, ".agents/skills/lookup/SKILL.md", md);
      write(dir, ".agents/skills/pr-open/SKILL.md", md);
      write(dir, ".codex/skills/fmt/SKILL.md", md);
      write(
        dir,
        ".mcp.json",
        JSON.stringify({ mcpServers: { remote: { url: "https://h.example/mcp" } } }),
      );
      write(
        dir,
        ".codex/config.toml",
        'model = "m"\n[mcp_servers.lookup]\ncommand = "npx"\nargs = ["-y", "lookup@1.0.0"]\n' +
          '[mcp_servers.remote]\nurl = "https://other.example/mcp"\n',
      );
      const { skills, mcpServers } = discoverAgentToolchain(dir);
      assert.deepEqual(
        skills.map((s) => s.source),
        [".claude/skills/pr-open", ".agents/skills/lookup", ".codex/skills/fmt"],
      );
      assert.deepEqual(
        mcpServers.map((s) => [s.name, s.source]),
        [
          ["remote", "https://h.example/mcp"],
          ["lookup", "npx"],
        ],
      );
    } finally {
      rmTemp(dir);
    }
  });

  it("skips a malformed .codex/config.toml", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-agent-sbom-codex-"));
    try {
      write(dir, ".codex/config.toml", "[mcp_servers.lookup\ncommand = ");
      assert.deepEqual(discoverAgentToolchain(dir), { skills: [], mcpServers: [] });
    } finally {
      rmTemp(dir);
    }
  });
});

it("binds Codex cwd and enabled settings and refuses an opaque env binding", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-mcp-launch-codex-"));
  t.after(() => rmTemp(dir));
  mkdirSync(join(dir, ".codex"));
  const config = join(dir, ".codex", "config.toml");
  const stdio = '[mcp_servers.search]\ncommand = "fixture-tool"\nargs = ["--query", "test"]\n';
  writeFileSync(config, stdio + 'cwd = "./first"\nenabled = true\n');
  const original = discoverProfileMcp(dir);
  assert.deepEqual(original.issues, []);
  const first = original.servers[0]?.launch_sha256;
  assert.match(first ?? "", /^[0-9a-f]{64}$/);
  writeFileSync(config, stdio + 'cwd = "./second"\nenabled = true\n');
  const second = discoverProfileMcp(dir).servers[0]?.launch_sha256;
  assert.match(second ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(second, first);
  writeFileSync(config, stdio + 'cwd = "./second"\nenabled = false\n');
  const disabled = discoverProfileMcp(dir).servers[0]?.launch_sha256;
  assert.match(disabled ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(disabled, second);
  writeFileSync(config, stdio + 'env = { SECRET = "marker" }\n');
  assert.deepEqual(discoverProfileMcp(dir), { issues: [], servers: [{ name: "search" }] });
});

it("reports ambiguous JSON keys as an incomplete MCP inventory", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "kit-mcp-launch-duplicate-"));
  t.after(() => rmTemp(dir));
  writeFileSync(
    join(dir, ".mcp.json"),
    '{"mcpServers":{"x":{"command":"first","comman\\u0064":"second"}}}',
  );
  assert.deepEqual(discoverProfileMcp(dir), { issues: [".mcp.json"], servers: [] });
});
