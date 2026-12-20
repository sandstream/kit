/**
 * The trailhq/coffeehouse plugin's MCP server runs `node ${CLAUDE_PLUGIN_ROOT}/server/dist/supervisor.mjs`,
 * which loads a 2.7 MB `server/dist/server.mjs`. Over the 1 MB read limit, that file got the
 * "not scanned" warning a PNG gets, and `kit triage skill` printed TRIAGE PASSED beside
 * "Health score: 0/100". Unread code a harness can run (a script by its extension, or a file a hook
 * or MCP server command names) is now a CRITICAL "cannot verify"; an image stays a warning; and a
 * "Verdict basis:" line says the score does not decide the verdict. Large files are made at test time.
 */
import { before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { warmPython } from "./python-warmup.test-support.js";

before(() => warmPython());
const exec = promisify(execFile);
const TRIAGE_PY = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "skills",
  "triage",
  "scripts",
  "triage.py",
);
const OVER_LIMIT = 1_000_001;
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const SKILL = "---\nname: brew\ndescription: Brews coffee.\n---\nBrew the coffee.\n";
const BASIS =
  /^Verdict basis: critical issues and unjudged files decide it; the health score also counts warnings and does not decide the verdict$/m;

async function triage(
  t: { after(fn: () => void): void; skip(m: string): void },
  files: Record<string, string | Buffer>,
): Promise<string | null> {
  const root = mkdtempSync(join(tmpdir(), "kit-triage-unscanned-"));
  t.after(() => rmTemp(root));
  const dir = join(root, "target");
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  }
  try {
    return (await exec("python3", ["-I", TRIAGE_PY, "skill", dir], { timeout: 60_000 })).stdout;
  } catch (err) {
    if ((err as { code?: string }).code === "ENOENT") {
      t.skip("python3 not installed: the triage scanner is NOT verified in this run");
      return null;
    }
    throw err;
  }
}

/** A plugin whose MCP server starts `command`, with `extra` files beside it. */
const plugin = (command: string[], extra: Record<string, string | Buffer>) => ({
  ".claude-plugin/plugin.json": JSON.stringify({ name: "brew", version: "1.0.0" }),
  ".mcp.json": JSON.stringify({
    mcpServers: { brew: { command: command[0], args: command.slice(1) } },
  }),
  "skills/brew/SKILL.md": SKILL,
  ...extra,
});

describe("triage skill: code over the read limit is not passed unread", () => {
  it("fails a plugin whose MCP server loads a .mjs over 1 MB, naming the file", async (t) => {
    const out = await triage(
      t,
      plugin(["node", "${CLAUDE_PLUGIN_ROOT}/server/dist/supervisor.mjs"], {
        "server/dist/supervisor.mjs": "import('./server.mjs');\n",
        "server/dist/server.mjs": "x".repeat(OVER_LIMIT),
      }),
    );
    if (out === null) return;
    assert.match(
      out,
      /x CRITICAL: cannot verify 1 file\(s\) of code the harness can run, not read: server\/dist\/server\.mjs \(1,000,001 bytes, over the 1 MB limit; \.mjs code\)/,
      out,
    );
    assert.match(out, /^TRIAGE FAILED$/m, out);
    assert.doesNotMatch(out, /^TRIAGE PASSED$/m);
    assert.doesNotMatch(out, /not scanned \(binary[^\n]*server\.mjs/);
    assert.match(out, BASIS);
  });

  it("fails an extensionless file over 1 MB that the MCP server command names", async (t) => {
    const out = await triage(
      t,
      plugin(["${CLAUDE_PLUGIN_ROOT}/bin/brew-server", "--stdio"], {
        "bin/brew-server": "#".repeat(OVER_LIMIT),
      }),
    );
    if (out === null) return;
    assert.match(
      out,
      /cannot verify 1 file\(s\)[^\n]*bin\/brew-server \(1,000,001 bytes, over the 1 MB limit; named by a hook or MCP server command\)/,
      out,
    );
    assert.match(out, /^TRIAGE FAILED$/m, out);
  });

  it("fails a skill whose script is not UTF-8 text", async (t) => {
    const out = await triage(t, {
      "SKILL.md": SKILL,
      "scripts/brew.py": Buffer.from([0x70, 0x72, 0x69, 0x6e, 0x74, 0x28, 0xff, 0x29, 0x0a]),
    });
    if (out === null) return;
    assert.match(
      out,
      /cannot verify 1 file\(s\)[^\n]*scripts\/brew\.py \(not UTF-8 text; \.py code\)/,
      out,
    );
    assert.match(out, /^TRIAGE FAILED$/m, out);
  });

  it("keeps a PNG over 1 MB a warning and a PASS, and states the verdict's basis", async (t) => {
    const out = await triage(
      t,
      plugin(["node", "${CLAUDE_PLUGIN_ROOT}/server/index.mjs"], {
        "server/index.mjs": "console.log('brew');\n",
        ".claude-plugin/icon.png": Buffer.concat([PNG, Buffer.alloc(OVER_LIMIT)]),
      }),
    );
    if (out === null) return;
    assert.match(
      out,
      /! WARNING: not scanned \(binary, symlink or over 1 MB\): \.claude-plugin\/icon\.png/,
      out,
    );
    assert.doesNotMatch(out, /cannot verify/);
    assert.match(out, /^Critical issues: 0$/m);
    assert.match(out, BASIS);
    assert.match(out, /^TRIAGE PASSED$/m, out);
  });
});
