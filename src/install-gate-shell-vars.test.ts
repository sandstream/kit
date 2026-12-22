/** A command whose words stand in a variable set in the same command (`X="git push --force"; $X`). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate, parseInstallCommand } from "./install-gate.js";
import { selfProtectCommandRefusal } from "./gate-self-protect.js";
import { resolvedTexts, withVariables } from "./install-gate-shell-vars.js";
import { shellWords, shellWordValue } from "./install-gate-words.js";

const PUSH = "git push --force origin main";
/** The refusal class of `command`, or "pass". */
const verdict = async (command: string): Promise<string> => {
  const v = await decideBashGate(command, {
    runTriage: async (type, target) => ({ type, target, passed: true, output: "" }),
  });
  return v.block ? v.refusal : "pass";
};
const words = (text: string) => shellWords(text).map(shellWordValue);

describe("a command in a variable is gated as the command it holds", () => {
  const pushes = [
    `X="${PUSH}"; $X`,
    `X='${PUSH}'; eval "$X"`,
    `X="${PUSH}"; bash -c "$X"`,
    `X="git"; bash -c "$X push --force"`,
    `A=git; B=push; $A $B --force`,
    `F=--force; git push $F`,
    `X="git push"; X+=" --force"; $X`,
    `A=(git push --force); "\${A[@]}"`,
    `A=(\n  git push\n  --force\n)\n"\${A[@]}"`,
    `for c in ls "${PUSH}"; do $c; done`,
    `X=ls; if a; then X="${PUSH}"; fi; $X`,
    `\${X:-${PUSH}}`,
    `$(which git) push --force`,
    `G=$(command -v git); $G push --force`,
    `declare -n r=X; X="${PUSH}"; $r`,
    `f() {\n  local -n r=X\n  $r\n}\nX="${PUSH}"\nf`,
    `X=ls; typeset -n r=X; r="${PUSH}"; $X`,
    `$SHELL -c '${PUSH}'`,
    `# don't\nX="${PUSH}"\n$X`,
  ];
  for (const command of pushes)
    it(command.replace(/\n/g, "⏎"), async () => assert.equal(await verdict(command), "force push"));

  it("a name reference kit does not follow is refused", async () => {
    for (const c of ["declare -n r; r=X; $r", "declare -n a=b; declare -n b=a; a=ls; $a -la"])
      assert.equal(await verdict(c), "computed command in inline code", c);
    assert.equal(await verdict("X=ls; declare -n r=X; $r -la"), "pass");
  });

  it("in every reader, not only the one for git", async () => {
    assert.equal(await verdict("D=.git; rm -rf $D"), "recursive delete of what cannot be rebuilt");
    assert.equal(await verdict("V=--no-verify; git commit $V -m x"), "git hook bypass");
    assert.equal(await verdict("X=npm; $X publish"), "package publish");
    const trail = selfProtectCommandRefusal("F=.kit-audit.jsonl; rm $F", "/w", "/h");
    assert.equal(trail?.refusal, "changes kit's trail");
  });
});

describe("a variable that is data stays data", () => {
  const harmless = [
    `MSG="never ${PUSH}"; git commit -m "$MSG"`,
    `X="a; ${PUSH}"; echo $X`,
    `K="node $S/cli.js"; $K check`,
    `K="node $PWD/dist/cli.js"; for s in a b; do $K $s --help; done`,
    `N=$(which node); $N a.js`,
    `for b in $S/*/bin/semgrep; do $b --version; done`,
    `$PYTHON x.py`,
    `T="\${T:-ls}"; $T -la`,
    `X='${PUSH}'; echo '$X'`,
  ];
  for (const command of harmless)
    it(command, async () => assert.equal(await verdict(command), "pass"));
});

it("an install read once more with its variables is not a second install", async () => {
  assert.equal(await verdict('S=/x; npm ci && echo "$S"'), await verdict("npm ci"));
  const probe = parseInstallCommand('S=/x; npm ci && echo "$S"');
  assert.equal(probe.bareSegments.length, 1);
  assert.equal(parseInstallCommand("cd a && npm ci; cd ../b && npm ci").bareSegments.length, 2);
});

describe("how a value is written in", () => {
  const written = (command: string) => withVariables(command);
  it("keeps the words of an array, and a value in quotes as one word", () => {
    const [array] = written(`A=(a "b c"); x "\${A[@]}"`);
    assert.deepEqual(words(array!).slice(-3), ["x", "a", "b c"]);
    const [quoted] = written(`A='b "c"'; x "$A"`);
    assert.deepEqual(words(quoted!).slice(-2), ["x", 'b "c"']);
  });
  it("gives one text for each value, and leaves a value kit cannot read as it is", () => {
    assert.deepEqual(written("X=a; X=b; $X"), ["X=a; X=b; a", "X=a; X=b; b"]);
    const texts = resolvedTexts("X=a; read X; $X").map((r) => r.text);
    assert.deepEqual(texts, ["X=a; read X; a", "X=a; read X; $X"]);
  });
  it("says nothing new without a variable", () => {
    assert.deepEqual(written("git status"), []);
    assert.deepEqual(written("echo $UNSET"), []);
  });
});

describe("a command built to cost time is read or refused fast", () => {
  const fill = (unit: string, n = 90_000) => unit.repeat(Math.floor(n / unit.length));
  const cases: Record<string, [string, "pass" | "unreadable nested command"]> = {
    "a value that doubles": [`A=xx;${fill("A=$A$A;")}`, "unreadable nested command"],
    "many values in a long text": [
      `${Array.from({ length: 9 }, (_, i) => `A=v${i};`).join("")}${fill("echo $A;")}`,
      "unreadable nested command",
    ],
    "many unclosed arrays": [fill("A=(a b "), "pass"],
    "many unclosed references": [`A=b;${fill("${A[@")}`, "pass"],
  };
  for (const [name, [command, want]] of Object.entries(cases))
    it(name, async () => {
      const start = performance.now();
      assert.equal(await verdict(command), want);
      assert.ok(performance.now() - start < 30_000);
    });
});
