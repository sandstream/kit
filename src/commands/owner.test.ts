import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { cmdOwner } from "./owner.js";
import { readHeartbeat } from "../owner-heartbeat.js";

const AGENT = { deputy: "person", confirmed: "2099-01-01", heartbeat_hours: 24 };

async function run(root: string, ...args: string[]): Promise<{ ok: boolean; out: string }> {
  const lines: string[] = [];
  const saved = { argv: process.argv, cwd: process.cwd(), log: console.log, error: console.error };
  process.argv = ["node", "kit", "owner", ...args];
  console.log = (...parts: unknown[]) => lines.push(parts.join(" "));
  console.error = (...parts: unknown[]) => lines.push(parts.join(" "));
  process.chdir(root);
  try {
    return { ok: await cmdOwner(), out: lines.join("\n") };
  } finally {
    process.chdir(saved.cwd);
    process.argv = saved.argv;
    console.log = saved.log;
    console.error = saved.error;
  }
}

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), "kit-owner-cmd-"));
  mkdirSync(join(root, "contracts"));
  const area = (key: string, agent?: object) => ({
    id: 1,
    key,
    name: key,
    adrs: [],
    owner: "person",
    prefix: [`src/${key}`],
    exact: [],
    ...(agent ? { agent } : {}),
  });
  writeFileSync(
    join(root, "contracts", "areas.json"),
    JSON.stringify({ areas: [area("memory", AGENT), area("keys")] }),
  );
  return root;
}

describe("kit owner", () => {
  it("records a heartbeat, and status then reports no problem", async () => {
    const root = repo();
    try {
      const before = await run(root, "status", "--json");
      assert.match(JSON.parse(before.out).problems[0], /memory: no heartbeat/);
      const beat = await run(root, "heartbeat", "memory", "--trigger", "schedule");
      assert.equal(beat.ok, true, beat.out);
      assert.equal(readHeartbeat(root, "memory")?.trigger, "schedule");
      const after = await run(root, "status", "--json");
      assert.deepEqual(JSON.parse(after.out).problems, []);
    } finally {
      rmTemp(root);
    }
  });

  it("refuses an area without an owner agent and a trigger that is not a short name", async () => {
    const root = repo();
    try {
      const none = await run(root, "heartbeat", "keys");
      assert.equal(none.ok, false);
      assert.match(none.out, /has no owner agent/);
      const bad = await run(root, "heartbeat", "memory", "--trigger", "\u001b[31mred");
      assert.equal(bad.ok, false);
      assert.equal(readHeartbeat(root, "memory"), undefined);
    } finally {
      rmTemp(root);
    }
  });
});
