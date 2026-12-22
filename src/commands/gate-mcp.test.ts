import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { cmdGateMcp } from "./gate-mcp.js";
import { COMMANDS } from "../cli.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

// Built at run time; neither is a real credential.
const ED25519 = generateKeyPairSync("ed25519")
  .privateKey.export({ type: "pkcs8", format: "pem" })
  .toString();
const TOKEN = ["github", "pat", randomBytes(41).toString("hex")].join("_");
const call = (tool_name: string, tool_input: unknown = {}) => ({ tool_name, tool_input });

it("kit gate-mcp runs this handler", () => assert.equal(COMMANDS["gate-mcp"], cmdGateMcp));

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");
const HARNESS: Record<string, object> = {
  "Claude Code": { session_id: "s", hook_event_name: "PreToolUse", tool_use_id: "t" },
  Codex: { session_id: "s", hook_event_name: "PreToolUse", turn_id: "u", model: "m" },
};

describe("gate-mcp: compiled, per harness", () => {
  for (const [harness, common] of Object.entries(HARNESS)) {
    it(`${harness}: exit 2 on a key and a merge, 0 on an ordinary call; the trail holds no value`, (t) => {
      const dir = mkdtempSync(join(tmpdir(), "kit-gate-mcp-"));
      t.after(() => rmTemp(dir));
      const run = (body: unknown) =>
        spawnSync(process.execPath, [CLI, "gate-mcp"], {
          cwd: dir,
          input: typeof body === "string" ? body : JSON.stringify(body),
          encoding: "utf8",
          env: { ...process.env, HOME: dir, USERPROFILE: dir, KIT_AUDIT_ANCHOR: "0" },
          timeout: 60_000,
        });
      const key = run({ ...common, ...call("mcp__s__t", { a: ED25519, b: TOKEN }) });
      assert.equal(key.status, 2, key.stderr);
      const secret = ED25519.split("\n")[1]!;
      assert.ok(!`${key.stdout}${key.stderr}`.includes(secret) && !key.stderr.includes(TOKEN));
      assert.equal(run({ ...common, ...call("mcp__x__merge_pull_request") }).status, 2);
      assert.equal(run({ ...common, ...call("mcp__s__t", { q: "weather" }) }).status, 0);
      for (const unread of ["", "not json", "null", "[]", { ...common, tool_name: "mcp__s__t" }])
        assert.equal(run(unread).status, 2, JSON.stringify(unread));
      const trail = readdirSync(dir).filter((f) => f.startsWith(".kit-audit") && f.endsWith("l"));
      assert.ok(trail.length > 0 && existsSync(join(dir, trail[0]!)), "a refusal is audited");
      const text = readFileSync(join(dir, trail[0]!), "utf8");
      assert.match(text, /gate-mcp/);
      assert.ok(!text.includes(secret) && !text.includes(TOKEN), "the audit row holds a value");
    });
  }
});
