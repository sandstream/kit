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

it("keeps what a shell without `[[` would run", () => {
  const same = [
    "[[ a ; npm i x ; echo b ]]",
    "[[ a || ! npm i x ]]",
    "[[ a || f() (npm i x) ]]",
    "[[ a\nnpm i x\n]]",
    "[[ a || $X push --force ]]",
    "[[ a > .env ]]",
    "[[ -n <(npm i x) ]]",
    "((f))",
    "((1 || f))",
    "((git -f))",
    // A test that stands in quotes, behind an apostrophe in a comment, in $'…' and in a document.
    "# '\nx ';[[ $a == ' ; npm i x ; ' ]] '",
    "echo $'\\'' ';[[ $a == ' ; npm i x ; ' ]] '",
    "cat <<E\nit's\nE\necho ';[[ $a == ' ; npm i x ; ' ]] '",
  ];
  for (const text of same) assert.equal(withoutTests(text), text);
  const literal: Record<string, string> = {
    "[[ $a || npm == x ]]; $X": "[[ ]] || npm == x; $X",
    '[[ $a =~ b|sh || "$b/x.sh" ]]': '[[ ]] || sh || "$b/x.sh"',
    "[[ -n $a &&\n  ( $b < $c || ! -f $d ) ]]": "[[ ]]",
    "[[ $a =~ ^(x|y z)$ ]]": "[[ ]]",
    '[[ $a == *"|"* && $b == "x; " ]]': "[[ ]]",
  };
  for (const [text, left] of Object.entries(literal)) assert.equal(withoutTests(text), left);
});

it("stays fast on text built to make it search", () => {
  const started = process.cpuUsage();
  for (const unit of ["[[ ", "(( ", "(", "if [[ a ", '[[ "a']) withoutTests(unit.repeat(16_000));
  assert.ok(process.cpuUsage(started).user < 20_000_000);
});
