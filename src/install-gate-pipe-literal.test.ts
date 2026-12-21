import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { pipedShellLiterals } from "./install-gate-pipe-literal.js";
import { splitHeredocs } from "./install-gate-heredoc.js";

// Assembled, so this file's text is not itself a command kit's gate-bash refuses.
const PUSH = ["git", "push", "--force", "origin", "main"].join(" ");

describe("pipedShellLiterals: what echo or printf pipes into a shell", () => {
  const cases: [string, string[]][] = [
    [`echo '${PUSH}' | bash`, [PUSH]],
    [`echo ${PUSH} | sh`, [PUSH]],
    [`echo -n "${PUSH}" | zsh -s`, [PUSH]],
    [`echo -e 'a\\nb' | dash`, ["a\nb"]],
    [`echo 'a\\nb' | dash`, ["a\\nb"]],
    [`printf 'x y\\n' | sh`, ["x y\n"]],
    [`printf '%s\\n' a b | sh`, ["a\nb\n"]],
    [`printf -- '100%% %s' a | sh`, ["100% a"]],
    [`printf '%d' 1 | sh`, []],
    [`echo '${PUSH}' | xargs -0 sh -c`, [PUSH]],
    [`echo '${PUSH}' | xargs -d x -0 bash -c`, [PUSH]],
    [`echo '${PUSH}' | xargs -I{} sh -c '{}'`, []],
    [`echo '${PUSH}' | xargs sh -c 'wc -c'`, []],
    [`echo '${PUSH}' | xargs rm`, []],
    [`echo '${PUSH}' | env A=1 bash`, [PUSH]],
    [`A=1 echo "$X ${PUSH}" 2>/dev/null | bash`, [`$X ${PUSH}`]],
    [`echo '${PUSH}' | tr a b | bash`, []],
    [`echo '${PUSH}' | bash run.sh`, []],
    [`echo '${PUSH}' | bash -c 'cat'`, []],
    [`echo '${PUSH}' | cat`, []],
    [`echo '${PUSH}'; bash`, []],
    [`x=$(echo '${PUSH}' | sh)`, [PUSH]],
    ["", []],
  ];
  for (const [command, expected] of cases) {
    it(command || "(empty)", () => {
      assert.deepEqual(pipedShellLiterals(command), expected);
    });
  }

  it("reads nothing past its size bound", () => {
    assert.deepEqual(pipedShellLiterals(`echo '${PUSH}' | sh ${"x".repeat(100_001)}`), []);
  });
});

describe("splitHeredocs hands the piped literal to every check, as a command text", () => {
  it("with and without a here-document in the command", () => {
    assert.deepEqual(splitHeredocs(`echo '${PUSH}' | bash`).expansions, [PUSH]);
    const command = `cat > notes.md <<'EOF'\necho '${PUSH}' | bash\nEOF\necho 'ls' | sh`;
    assert.deepEqual(splitHeredocs(command).expansions, ["ls"]);
  });
});
