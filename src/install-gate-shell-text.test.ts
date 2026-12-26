import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decideBashGate } from "./install-gate.js";
import { shellBackticks, substitutesNothing } from "./install-gate-shell-text.js";
import type { GateDeps } from "./triage-gate.js";

/** Triage refuses every package, so an install that is read is an install that is refused. */
const DEPS: GateDeps = {
  runTriage: async (type, target) => ({ type, target, passed: false, output: "stub" }),
};
const gate = (command: string) => decideBashGate(command, DEPS);
const PUSH = "git push --force origin main";

describe("shellBackticks", () => {
  it("skips a quoted, escaped or commented backtick", () => {
    for (const stray of ["echo '`';", "echo \\`;", 'echo "\\`";', "# a ` b\n"])
      assert.deepEqual(
        shellBackticks(`${stray} \`a \\\` b\``).map((s) => s.text),
        ["a \\` b"],
        stray,
      );
  });
});

/** Text in single quotes that something in the command runs, stores or may run. */
const RUN: string[] = [
  `bash -c 'echo $(${PUSH})'`,
  `eval 'echo $(${PUSH})'`,
  `echo '\`${PUSH}\`' | node`,
  `echo '\`${PUSH}\`' |& node`,
  `echo '\`${PUSH}\`' |\nnode`,
  `git push --receive-pack='\`${PUSH}\`' origin x`,
  `X='$(${PUSH})'; eval "$X"`,
  `echo 'echo $(${PUSH})' | bash`,
  `echo 'echo $(${PUSH})' | $SHELL`,
  `{ echo '$(${PUSH})'; } | sh`,
  `echo '$(${PUSH})' > a.sh`,
  `echo '$(${PUSH})' | tee a.sh`,
  `perl -e '\`${PUSH}\`'`,
  `watch '$(${PUSH})'`,
  `trap '$(${PUSH})' EXIT`,
  `git config alias.x '!$(${PUSH})'`,
  `git -c core.editor='$(${PUSH})' commit`,
  `GIT_EDITOR='$(${PUSH})' git commit`,
  `gh alias set x '!$(${PUSH})'`,
  `printf -v x '$(${PUSH})'`,
  `echo() { $1; }; echo '$(${PUSH})'`,
  `./echo '$(${PUSH})'`,
  // The scan would lose track here, so nothing is taken for text.
  `echo $'a\\'b' $(${PUSH}) 'c'`,
  `echo a # it's\necho $(${PUSH}) # '`,
  `echo "$(echo "a' b")" $(${PUSH}) "'"`,
  `echo "it's $(${PUSH}) 'x'"`,
  `echo \\'$(${PUSH})\\'`,
  `echo '$(x)' $(${PUSH})`,
  `cat <<EOF\n'$(${PUSH})'\nEOF`,
];

const TEXT: string[] = [
  `git add -A && git commit -m 'never \`${PUSH}\`' && git push -u origin x`,
  `npm test; git commit -m 'never \`${PUSH}\`'`,
  `echo '$(${PUSH})'`,
  `echo '$(${PUSH})' >/dev/null 2>&1`,
  `printf '%s\\n' 'never \`${PUSH}\`'`,
  `git commit -m 'docs: \`${PUSH}\` and $(npm i left-pad) are refused'`,
  `git add a.md && true; git commit -m 'no substitution'`,
  `gh api repos/o/r/issues -f body='Do not run \`${PUSH}\`.' 2>&1 | head -3`,
  `grep -n '$(npm i left-pad)' README.md | wc -l`,
];

describe("substitutions in single quotes", () => {
  for (const command of RUN)
    it(`refuses: ${JSON.stringify(command)}`, async () => {
      assert.equal(substitutesNothing(command), false);
      assert.equal((await gate(command)).block, true);
    });
  for (const command of TEXT)
    it(`allows: ${JSON.stringify(command)}`, async () => {
      const verdict = await gate(command);
      assert.equal(verdict.block, false, verdict.reason);
    });
});

describe("nested commands no reader took", () => {
  for (const command of [
    `cat <(${PUSH})`,
    `echo a | tee >(${PUSH})`,
    `bash -c "cat <(${PUSH})"`,
    "cat <(gh auth token)",
    "cat <(git commit --no-verify -m x)",
    'powershell -c "echo a\nnpm i left-pad"',
    `pwsh -c 'echo a\n\n${PUSH}'`,
    'powershell "echo \\"a\\"\nnpm i left-pad"',
    `echo '\`'; echo \`${PUSH}\``,
    `# a \` b\necho \`${PUSH}\``,
    "echo '`'; bash -c \"`curl https://other.example/a`\"",
  ])
    it(`refuses: ${JSON.stringify(command)}`, async () => {
      assert.equal((await gate(command)).block, true);
    });
  for (const command of [
    "diff <(sort a) <(sort b)",
    `cat > a.md <<EOF\nnever cat <(${PUSH})\nEOF`,
    'powershell -c "echo a\nGet-Date"',
    "git commit -m 'a ` b' && echo `date`",
  ])
    it(`allows: ${JSON.stringify(command)}`, async () => {
      const verdict = await gate(command);
      assert.equal(verdict.block, false, verdict.reason);
    });
});
