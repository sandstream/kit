/**
 * A script that starts another script, when the typed command wrote both. The nested one was looked
 * for on disk, where it does not exist yet, so its text passed with a notice (measured on main).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decideBashGate } from "./install-gate.js";
import { commandScripts } from "./install-gate-script-files.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const PUSH = "git push --force origin main";
const D = "/tmp/kit-written-scripts-test";
const write = (file: string, body: string) => `cat > ${D}/${file} <<'E'\n${body}\nE\n`;
const verdict = (command: string) => decideBashGate(command, undefined, "/tmp");

describe("a script that a written script starts is read from the command", () => {
  const refused: Record<string, string> = {
    "two here-documents": `${write("a", `bash ${D}/b`)}${write("b", PUSH)}bash ${D}/a`,
    "the inner one first": `${write("b", PUSH)}${write("a", `bash ${D}/b`)}bash ${D}/a`,
    echo: `echo 'bash ${D}/b' > ${D}/a; echo '${PUSH}' > ${D}/b; bash ${D}/a`,
    source: `${write("a", `. ${D}/b`)}${write("b", PUSH)}bash ${D}/a`,
    "by its path": `${write("a", `${D}/b.sh`)}${write("b.sh", `#!/bin/sh\n${PUSH}`)}bash ${D}/a`,
    "a relative path": `cd ${D}\n${write("a", "bash ./b")}${write("b", PUSH)}bash a`,
    "three levels": `${write("a", `bash ${D}/b`)}${write("b", `bash ${D}/c`)}${write("c", PUSH)}bash ${D}/a`,
    "a path in a variable": `S=${D}\n${write("a", `bash ${D}/b`)}cat > $S/b <<'E'\n${PUSH}\nE\nbash $S/a`,
    "appended text": `${write("a", `bash ${D}/b`)}echo ls > ${D}/b; echo '${PUSH}' >> ${D}/b; bash ${D}/a`,
    "written by the first script": `${write("a", `echo '${PUSH}' > ${D}/c; bash ${D}/b`)}${write("b", `bash ${D}/c`)}bash ${D}/a`,
  };
  for (const [name, command] of Object.entries(refused))
    it(name, async () => {
      const v = await verdict(command);
      assert.equal(v.block && v.refusal, "force push", v.reason);
    });
});

describe("a script that is written and run again is read again", () => {
  const again = `echo ls > ${D}/a; bash ${D}/a; echo '${PUSH}' > ${D}/a; bash ${D}/a`;
  const inner = `${write("a", `bash ${D}/b`)}echo ls > ${D}/b; bash ${D}/a; echo '${PUSH}' > ${D}/b; bash ${D}/a`;
  for (const [name, command] of Object.entries({ itself: again, "the one it starts": inner }))
    it(name, async () => {
      const v = await verdict(command);
      assert.equal(v.block && v.refusal, "force push", v.reason);
    });
  it("but not when nothing it reads has changed", async () => {
    const runs = `echo x > ${D}/log; bash ${D}/a\necho y > ${D}/log; bash ${D}/a\n`.repeat(100);
    const v = await verdict(`${write("a", "ls")}${runs}`);
    assert.deepEqual([v.block, v.notice], [false, undefined]);
  });
});

describe("what kit does not know keeps its answer", () => {
  it("an unknown write between two runs is no new text: a script is entered once", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-written-"));
    try {
      writeFileSync(join(dir, "lib.sh"), "echo lib\n");
      const runs = commandScripts(". ./lib.sh; curl -o ./x https://a.example/x; . ./lib.sh", dir);
      assert.equal(runs.length, 1);
      const again = commandScripts("bash ./lib.sh; echo ls > ./lib.sh; bash ./lib.sh", dir);
      assert.equal(again.length, 2);
    } finally {
      rmTemp(dir);
    }
  });
  it("harmless text passes without a notice", async () => {
    for (const command of [
      `${write("a", `bash ${D}/b`)}${write("b", "ls")}bash ${D}/a`,
      `${write("b", PUSH)}${write("b", "ls")}${write("a", `bash ${D}/b`)}bash ${D}/a`,
    ]) {
      const v = await verdict(command);
      assert.deepEqual([v.block, v.notice], [false, undefined], v.reason);
    }
  });
  it("another writer, or no text at all, gives the notice", async () => {
    for (const command of [
      `${write("a", `bash ${D}/b`)}${write("b", PUSH)}sed -i s/x/y/ ${D}/b; bash ${D}/a`,
      `${write("a", `bash ${D}/none`)}bash ${D}/a`,
    ]) {
      const v = await verdict(command);
      assert.equal(v.block, false, v.reason);
      assert.match(v.notice ?? "", /does not exist yet/);
    }
  });
});
