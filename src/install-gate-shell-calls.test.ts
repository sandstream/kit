/** Arguments that a function or a `-c` program runs (`t(){ "$@"; }; t git push --force`). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { calledText, commandAt } from "./install-gate-shell-calls.js";
import { shellWords } from "./install-gate-words.js";

const PUSH = "git push --force origin main";
const blocked = async (command: string) => (await decideBashGate(command)).block;

describe("arguments that are run as a command are read as one", () => {
  const run = [
    `t(){ "$@"; }; t ${PUSH}`,
    `t(){ local n=$1; shift; "$@"; }; t label ${PUSH}`,
    `t(){ time "$@"; }\nt ${PUSH}`,
    `t(){ eval "$2"; }; t name '${PUSH}'`,
    `function t { $1; }; t "${PUSH}"`,
    `bash -c '"$@"' _ ${PUSH}`,
    `set -- ${PUSH}; "$@"`,
  ];
  for (const command of run)
    it(command.replace(/\n/g, "⏎"), async () => assert.ok(await blocked(command)));

  it("and arguments that are only printed are not", async () => {
    assert.equal(calledText(`say(){ echo "$@"; }; say ${PUSH}`), "");
    assert.equal(await blocked(`say(){ echo "$@"; }; say ${PUSH}`), false);
    assert.equal(await blocked(`t(){ "$@"; }; t ls -la; echo '${PUSH}'`), false);
  });
});

describe("commandAt", () => {
  const at = (text: string) => commandAt(shellWords(text));
  it("skips keywords, declarations, assignments and arrays", () => {
    assert.equal(at("then X=1 git push"), 2);
    assert.equal(at("export A=1 B=2"), 3);
    assert.equal(at("A=(ls $X b) cmd"), 3);
    assert.equal(at("git push"), 0);
  });
});
