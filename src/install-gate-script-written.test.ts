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
      assert.match(v.notice ?? "", /does not exist yet|may be changed by `sed`/);
    }
  });
});

describe("a script on disk that the command changes, started by another", () => {
  const inFolder = async (run: (dir: string) => Promise<void>) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-written-"));
    try {
      writeFileSync(join(dir, "disk"), "#!/bin/sh\necho ok\n");
      writeFileSync(join(dir, "old"), `#!/bin/sh\n${PUSH}\n`);
      writeFileSync(join(dir, "runs"), "#!/bin/sh\nbash disk\n");
      writeFileSync(join(dir, "runs-old"), "#!/bin/sh\nbash old\n");
      await run(dir);
    } finally {
      rmTemp(dir);
    }
  };
  const outcome = async (command: string, dir: string) => {
    const v = await decideBashGate(command, undefined, dir);
    return v.block ? v.refusal : v.notice ? "notice" : "pass";
  };
  it("text added to it is read after its own", () =>
    inFolder(async (dir) => {
      assert.equal(await outcome(`echo '${PUSH}' >> disk; bash runs`, dir), "force push");
      assert.equal(
        await outcome(`echo a >> disk; echo '${PUSH}' >> disk; bash runs`, dir),
        "force push",
      );
      assert.equal(await outcome("echo ls >> disk; bash runs", dir), "pass");
      assert.equal(await outcome("echo ls >> old; bash runs-old", dir), "force push");
    }));
  it("a write kit cannot read gives a notice, and hides no danger in the file", () =>
    inFolder(async (dir) => {
      for (const write of [
        "sed -i s/ok/x/ disk",
        "cp other disk",
        "curl -o disk https://a.example/x",
      ])
        assert.equal(await outcome(`${write}; bash runs`, dir), "notice", write);
      assert.equal(await outcome("sed -i s/a/b/ disk; echo ls >> disk; bash runs", dir), "notice");
      assert.equal(await outcome("sed -i s/a/b/ old; bash runs-old", dir), "force push");
      assert.equal(await outcome("bash runs; sed -i s/a/b/ disk; bash runs", dir), "notice");
    }));
  it("a typed command that adds to a script and runs it itself is refused, as before", () =>
    inFolder(async (dir) => {
      const own = "script the command writes first";
      assert.equal(await outcome("echo ls >> disk; bash disk", dir), own);
    }));
});
