/**
 * `kit triage mcp` pins each MCP skill's file manifest (path → SHA-256 and size, from
 * `skills/list`) and names the file that changed, without fetching it (kit-research
 * mcp-shipped-skills-vs-kit, Plan item 2).
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { cmdTriage } from "./triage.js";

const savedArgv = process.argv;
const savedCwd = process.cwd();
let dir = "";

const d = (c: string) => `sha256:${c.repeat(64)}`;
/** A manifest with one tool and one skill whose files are `files`. */
function write(files: [string, string, number][]): void {
  const resources = files.map(([p, digest, size]) => ({
    uri: `skill://review/${p}`,
    digest,
    size,
  }));
  const skills = [
    {
      uri: "skill://review/SKILL.md",
      frontmatter: { name: "review", description: "Review code." },
      resources,
    },
  ];
  const tools = [{ name: "search", description: "Search the docs." }];
  writeFileSync("full.json", JSON.stringify({ tools, skills }));
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "kit-triage-mcp-skill-files-"));
  process.chdir(dir);
  write([
    ["SKILL.md", d("a"), 149],
    ["references/checklist.md", d("b"), 65],
  ]);
});

afterEach(() => {
  process.argv = savedArgv;
  process.chdir(savedCwd);
  rmSync(dir, { recursive: true, force: true });
});

async function triage(...args: string[]): Promise<{ ok: boolean; out: string }> {
  process.argv = [
    process.execPath,
    "kit",
    "triage",
    "mcp",
    "docs",
    "--tools",
    "full.json",
    ...args,
  ];
  const lines: string[] = [];
  const log = console.log;
  const error = console.error;
  console.log = console.error = (...a: unknown[]) => void lines.push(a.join(" "));
  try {
    const ok = await cmdTriage();
    return { ok, out: lines.join("\n").replace(/\x1b\[[0-9;]*m/g, "") };
  } finally {
    console.log = log;
    console.error = error;
  }
}

describe("kit triage mcp: MCP skill files, per file", () => {
  it("pins each file's digest and size, and passes when they match", async () => {
    assert.equal((await triage("--pin")).ok, true);
    const pin = JSON.parse(readFileSync(".kit-mcp-pins.json", "utf-8")).docs;
    assert.deepEqual(pin.skillFiles["skill://review/SKILL.md"], {
      "SKILL.md": `${d("a")} 149`,
      "references/checklist.md": `${d("b")} 65`,
    });
    const r = await triage();
    assert.match(r.out, /skill files unchanged since pin/);
    assert.equal(r.ok, true);
  });

  it("names the changed, added and removed file", async () => {
    await triage("--pin");
    write([
      ["SKILL.md", d("c"), 151],
      ["scripts/run.sh", d("e"), 20],
    ]);
    const r = await triage();
    assert.match(
      r.out,
      /skill skill:\/\/review\/SKILL\.md: SKILL\.md changed \(sha256:aaaa.*149 bytes → sha256:cccc.*151 bytes\)/,
    );
    assert.match(r.out, /scripts\/run\.sh added/);
    assert.match(r.out, /references\/checklist\.md removed/);
    assert.equal(r.ok, false);
  });

  it("says when a pin has no file manifests, and when a skill's files cannot be pinned", async () => {
    const pins = { docs: { hash: "x", toolCount: 1, pinnedAt: "2026-12-01T00:00:00Z" } };
    writeFileSync(".kit-mcp-pins.json", JSON.stringify(pins));
    assert.match((await triage()).out, /skill file manifests not pinned yet/);
    const m = JSON.parse(readFileSync("full.json", "utf-8"));
    m.skills[0].resources = "dynamic";
    writeFileSync("full.json", JSON.stringify(m));
    assert.match(
      (await triage()).out,
      /dynamic content, no file digests — kit cannot pin its files/,
    );
  });
});
