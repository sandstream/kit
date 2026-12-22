import { it } from "node:test";
import assert from "node:assert/strict";
import { withoutTests } from "./install-gate-shell-tests.js";

it("takes out a test and an arithmetic command, and nothing beside them", () => {
  const cases: Record<string, string> = {
    '[[ a && "$b" == x ]] && $X': "[[ ]] && $X",
    "if [[ -n $a || ( $b ) ]]; then $Y; fi": "if [[ ]]; then $Y; fi",
    '[[ "a ]] b" ]]; $X': "[[ ]]; $X",
    "(( $a < 3 )) || $Z": "[[ ]] || $Z",
  };
  for (const [text, left] of Object.entries(cases)) assert.equal(withoutTests(text), left);
  for (const same of ['echo "[[ "; $X; echo " ]]"', "echo [[ ; $X ]]", "(($X); ($Y))", "[[ a; $X"])
    assert.equal(withoutTests(same), same);
});

it("stays fast on text built to make it search", () => {
  const started = process.cpuUsage();
  for (const unit of ["[[ ", "(( ", "(", "if [[ a ", '[[ "a']) withoutTests(unit.repeat(16_000));
  assert.ok(process.cpuUsage(started).user < 20_000_000);
});
