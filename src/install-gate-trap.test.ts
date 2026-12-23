/** The command in `trap '…' EXIT` passed every check on main. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { trapPrograms } from "./install-gate-trap.js";

const PUSH = "git push --force origin main";

describe("trap", () => {
  it("its command is read, also in control flow and in a nested shell", async () => {
    for (const command of [
      `trap '${PUSH}' EXIT`,
      `trap -- "${PUSH}" 0 INT`,
      `trap 'if true; then ${PUSH}; fi' EXIT`,
      `bash -c "trap '${PUSH}' EXIT"`,
      `X='${PUSH}'; trap "$X" EXIT`,
    ])
      assert.ok((await decideBashGate(command)).block, command);
  });
  it("is found only where a trap sets one", () => {
    assert.deepEqual(trapPrograms("trap 'a b' EXIT; builtin trap c INT"), ["a b", "c"]);
    for (const text of ["trap", "trap - EXIT", "trap -p EXIT", "trap '' INT", "echo trap 'a' b"])
      assert.deepEqual(trapPrograms(text), [], text);
  });
  it("a harmless one passes", async () => {
    for (const command of ["trap 'rm -f \"$T\"' EXIT", "T=$(mktemp -d); trap 'rm -rf \"$T\"' EXIT"])
      assert.equal((await decideBashGate(command)).block, false, command);
  });
});
