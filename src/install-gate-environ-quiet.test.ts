import { it } from "node:test";
import assert from "node:assert/strict";
import { withoutQuietSearches } from "./install-gate-environ-quiet.js";

// What is refused and what passes are rows of contracts/gate-bypass-ledger.tsv (tok-*environ-*).
it("takes out the quiet search only, also inside a `sh -c` program", () => {
  const search = `tr '\\0' '\\n' < "$e" | grep -qF "$1"`.replace("$e", "/proc/7/environ");
  const text = (command: string) => `sh -c "\n  # < /proc/1/environ\n  ${command} && n=1; cat x"`;
  assert.match(withoutQuietSearches(text(search)), /^sh -c "\n\n\s+: && n=1; cat x"$/);
  const printed = text(search.replace("-qF", "-F"));
  assert.match(withoutQuietSearches(printed), /grep -F/);
});
