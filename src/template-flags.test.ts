import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { describe, it } from "node:test";
import { flagsForCommand } from "./flag-surface.js";

const root = join(import.meta.dirname, "..");
// Flags every command accepts (see the "accepted:" list kit prints for an unknown flag).
const GLOBAL = new Set([
  "--read-only",
  "--readonly",
  "--non-interactive",
  "--env",
  "--help",
  "--version",
]);

/** Every `kit <verb> … --flag` a shipped CI template runs, with the file and line it is on. */
function templateCalls(): { file: string; line: number; verb: string; flags: string[] }[] {
  const files = execFileSync("git", ["ls-files", "templates"], { cwd: root, encoding: "utf8" })
    .split("\n")
    .filter((f) => /\.(ya?ml)$/.test(f));
  const out: { file: string; line: number; verb: string; flags: string[] }[] = [];
  for (const file of files) {
    readFileSync(join(root, file), "utf8")
      .split("\n")
      .forEach((text, i) => {
        if (/^\s*#/.test(text)) return;
        for (const m of text.matchAll(/(?:^|[\s;&|=])kit\s+([a-z][a-z-]*)((?:\s+[^\s;&|]+)*)/g)) {
          const flags = [...m[2].matchAll(/\s(--[a-z][a-z-]*)/g)].map((f) => f[1]);
          out.push({ file, line: i + 1, verb: m[1], flags });
        }
      });
  }
  return out;
}

describe("shipped CI templates", () => {
  it("call kit only with flags kit accepts", () => {
    const calls = templateCalls();
    assert.ok(
      calls.some((c) => c.verb === "check"),
      "expected the templates to run kit check",
    );
    const bad: string[] = [];
    for (const c of calls) {
      const known = flagsForCommand(c.verb);
      if (!known) continue; // a verb with no flag declaration owns its arguments
      for (const f of c.flags) {
        if (!known.includes(f) && !GLOBAL.has(f))
          bad.push(`${c.file}:${c.line} kit ${c.verb} ${f}`);
      }
    }
    assert.deepEqual(bad, []);
  });
});
