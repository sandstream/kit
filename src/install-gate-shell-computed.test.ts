/** A typed command that kit cannot read is refused: `eval "$X"`, `bash -c "$X"`, `$CMD a`. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { computedCommandRefusal, unreadCommand } from "./install-gate-shell-computed.js";

const refusal = async (command: string): Promise<string> => {
  const v = await decideBashGate(command);
  return v.block ? v.refusal : "pass";
};

describe("a command kit cannot read is refused", () => {
  const unread = [
    'eval "$X"',
    "eval $X",
    'eval "$X --flag"',
    'bash -c "$X"',
    "bash -lc '$X'",
    'sudo sh -c "$X"',
    'timeout 5 bash -c "$X"',
    'bash <<< "$X"',
    'echo "$X" | sh',
    'eval "$(cat x)"',
    "eval `cat x`",
    'bash -c "$(cat x)"',
    "$CMD",
    "$CMD a",
    '"$CMD" a',
    "${CMD} a",
    "${!X} a",
    "${X#a} b",
    "$(cat x) a",
    "true && $CMD a",
    "if $CMD; then ls; fi",
    "y=$($CMD a)",
    "A=1 $CMD a",
    "read X < f; $X a",
    'X="$Y"; eval "$X"',
  ];
  for (const command of unread)
    it(command, async () =>
      assert.equal(await refusal(command), "computed command in inline code"),
    );

  it("names the unknown word, and a known danger before it", async () => {
    assert.match(computedCommandRefusal({ command: 'eval "$(cat x)"' })!.reason, /`\$\(cat x\)`/);
    assert.equal(await refusal("$CMD a; git push --force"), "force push");
  });
});

describe("a command kit can read passes", () => {
  const read = [
    '"$HOME/bin/tool" a',
    "$S/run.sh a",
    'bash "$D/x.sh"',
    'sh "$F"',
    'bash -c "cd $D && ls"',
    'sh -c "until grep -q x $F; do sleep 1; done"',
    'eval "$(ssh-agent -s)"',
    'eval "$(/opt/homebrew/bin/brew shellenv)"',
    'eval "$(mise activate bash)"',
    'X=1; echo "$X"',
    'jq . <<< "$S"',
    'A=(\n  "$X"\n  "$Y"\n)\nls "${A[@]}"',
    `for c in 'bash -c "$(cat x)"' 'b'; do echo "$c"; done`,
    "command -v $X || echo none",
    "case $x in $y) ls;; esac",
    "PYTHONPATH=$P python3 x.py",
    'export PATH="$P:$PATH"',
    '[ -n "$X" ] && ls',
    "echo 'eval \"$X\"'",
    'while read -r l; do echo "$l"; done < f',
    "# $1 is the name\nls",
    't(){ "$@"; }; t ls',
  ];
  for (const command of read)
    it(command.replace(/\n/g, "⏎"), () => assert.equal(unreadCommand(command), null));
});

it("a here-document no shell reads is data", async () => {
  assert.equal(await refusal("cat <<EOF\n$X a\nEOF"), "pass");
});

describe("settings a tool prints for the shell", () => {
  it("are only read from a plain call of that tool", () => {
    for (const body of [
      "ssh-agent; cat x",
      "brew shellenv | sed s/a/b/",
      "brew $X",
      "sh ssh-agent",
    ])
      assert.notEqual(unreadCommand(`eval "$(${body})"`), null, body);
    assert.notEqual(unreadCommand('bash -c "$(brew shellenv)"'), null);
  });
});
