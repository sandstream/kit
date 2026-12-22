import { it } from "node:test";
import assert from "node:assert/strict";
import { markOwnTemp, OWN_TEMP } from "./install-gate-script-temp.js";

// The shapes that stay refused are rows of contracts/gate-bypass-ledger.tsv (wrap-script-env-*).
it("marks only the target of the write, and nothing once a sourced script can change it", () => {
  const text = '. ./l.sh\nd=$(mktemp -d)\necho a > "$d/b"; echo a > "$d/.env"\n';
  const mark = (lib: string[] | null) =>
    markOwnTemp(text, { typed: "bash x.sh", sourced: new Map([["./l.sh", lib]]), dir: "/w" });
  assert.equal(mark(["f() { :; }\n"]), text.replace('"$d/.env"', `${OWN_TEMP}/.env`));
  for (const lib of [["f() { d=.; }\n"], ["ln -s . x\n"], ['eval "$1"\n'], ["a 'b\n"], null])
    assert.equal(mark(lib), text);
});
