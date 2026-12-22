import { it } from "node:test";
import assert from "node:assert/strict";
import { scriptCommands } from "./install-gate-script-commands.js";

/** Each command as its first word, the kinds of block around it, and what joins it. */
const shape = (text: string) =>
  scriptCommands(text)?.commands.flatMap(({ words, block, before, after }) => {
    let at = "";
    for (let b = block; b.parent; b = b.parent) at = `${b.kind}/${at}`;
    return words.length > 0 ? [`${before} ${at}${words[0]!.text} ${after}`] : [];
  });

it("says where each command stands and what joins it", () => {
  const cases: Record<string, string[] | undefined> = {
    "a && b | c": ["; a &&", "&& b |", "| c ;"],
    "f() { a; }; (b || c) # d": ["; function/a ;", "; group/b ||", "|| group/c ;"],
    "if a; then b; else c; fi": ["; branch/a ;", "; branch/b ;", "; branch/c ;"],
    'case "$x" in (a|b) c ;; *) d ;; esac': ["; branch/c ;", "; branch/d ;"],
    "cat <<A >x\nb )\nA\n[[ a && b ]] && ((c)) &": ["; cat ;", "; [[ a && b ]] &&", "&& ((c)) &"],
    'x=$(case y in z) echo ")" ;; esac)': ['; x=$(case y in z) echo ")" ;; esac) ;'],
  };
  for (const [text, expected] of Object.entries(cases))
    assert.deepEqual(shape(text), expected, text);
});

it("gives up on what it cannot follow, however deep", () => {
  const broken = ["a (b", "if a; fi; fi", "{ a; )", "cat <<A\nb", "a 'b", "}", '"${a:-it\'s}"'];
  for (const text of [...broken, '"$('.repeat(20_000)]) assert.equal(scriptCommands(text), null);
});
