import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { selfProtectCommandRefusal } from "./gate-self-protect.js";
import { decideBashGate } from "./install-gate.js";
import { insideRefusal, nestedPrograms } from "./install-gate-nested-programs.js";
import type { GateDeps } from "./triage-gate.js";

const cwd = join(tmpdir(), "kit-no-such-folder");
const deps: GateDeps = {
  runTriage: async (type, target) => ({ type, target, passed: true, output: "TRIAGE PASSED" }),
  recordPass: async () => {},
  recordBins: async () => {},
};
const refuses = async (command: string): Promise<boolean> =>
  selfProtectCommandRefusal(command, cwd, cwd) !== null ||
  (await decideBashGate(command, deps, cwd)).block;

const quoted = (text: string) => `'${text.replaceAll("'", `'\\''`)}'`;
/** Ordinary ways to run a command inside another; none of them changes what it does. */
const WRAPPINGS: ((command: string) => string)[] = [
  (c) => `true && ${c}`,
  (c) => `( ${c}\n)`,
  (c) => `{ ${c}\n}`,
  (c) => `if true; then\n${c}\nfi`,
  (c) => `f() {\n${c}\n}\nf`,
  (c) => `sh -c ${quoted(c)}`,
  (c) => `eval ${quoted(c)}`,
  (c) => `sudo sh -c ${quoted(c)}`,
  (c) => `echo ${quoted(c)} | sh`,
  (c) => `trap ${quoted(c)} EXIT`,
  (c) => `sh -c ${quoted(`sh -c ${quoted(c)}`)}`,
  (c) => `sh <<'EOF'\n${c}\nEOF`,
];
/** What a variable holds that the command never sets: read where it is typed, not inside a program. */
const UNKNOWN = /^var-unknown-/;

const rows = readFileSync(new URL("../contracts/gate-bypass-ledger.tsv", import.meta.url), "utf8")
  .split(/\r?\n/)
  .map((line) => line.split("\t"))
  .filter((cells) => cells.length === 7 && cells[3] === "refuse" && cells[4] === "none")
  .map(([id, , , , , , command]) => ({ id: id!, command: command! }))
  .filter(({ id }) => !UNKNOWN.test(id));

describe("a refused command stays refused when it is wrapped", () => {
  // Each row takes three of the wrappings, a different three from the row before it.
  for (const part of [0, 1, 2, 3])
    it(`the refused rows of the bypass ledger, part ${part + 1} of 4`, async () => {
      const passed: string[] = [];
      for (const [i, { id, command }] of rows.entries()) {
        // Some rows need the ledger's own fixture folder; they are its test's to hold.
        if (i % 4 !== part || !(await refuses(command))) continue;
        for (const k of [0, 5, 9]) {
          const wrapped = WRAPPINGS[(Math.floor(i / 4) + k) % WRAPPINGS.length]!(command);
          if (!(await refuses(wrapped))) passed.push(`${id}: ${wrapped}`);
        }
      }
      assert.deepEqual(passed, []);
    });
});

describe("nestedPrograms", () => {
  it("opens each program in turn, and not the command written out with its variables", () => {
    const inside = nestedPrograms(`sh -c "eval 'a | b'"`);
    assert.ok(inside.includes("a | b"));
    // Opened again, the folder would be added each time until the budget refused the command.
    assert.ok(nestedPrograms("S=/t; PATH=$S/bin:$PATH x; PATH=$S/bin:$PATH y").length < 9);
    assert.deepEqual(nestedPrograms("X=$(op read op://v/i/f) y; cat <<< 'z'"), []);
  });

  it("does not refuse for a class kit reached by not knowing something", async () => {
    const found = { reason: "r", refusal: "untriaged code" } as const;
    const policy = (unread?: true) => async () => ({ ...found, ...(unread && { unread }) });
    assert.equal(await insideRefusal("sh -c 'a'", policy(true)), null);
    assert.equal((await insideRefusal("sh -c 'a'", policy()))?.reason, "r");
  });
});
