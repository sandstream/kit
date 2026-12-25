import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { tokenRead } from "./install-gate-token-reads.js";
import { withoutTextSearches } from "./install-gate-text-search.js";

describe("withoutTextSearches", () => {
  it("lets a search in files, git and the forge name a token", () => {
    for (const command of [
      "ls src | grep -iE 'token-read|gh-token'",
      "git ls-tree -r --name-only HEAD | grep -E 'token|gh'",
      "git -C ../kit diff | grep GH_TOKEN",
      "gh api repos/o/r/actions/jobs/1/logs 2>/dev/null | grep -n 'GitHub step'",
      "grep -rn budget docs | grep -v token | head",
      "ls | sort | sed -n /token/p",
    ])
      assert.equal(tokenRead(command), null, command);
  });

  it("still refuses a filter that the environment or a token can reach", () => {
    for (const command of [
      "env | grep TOKEN",
      "ls; env | sort | grep GH_TOKEN",
      "ls | xargs env | grep TOKEN",
      "docker exec c env | grep TOKEN",
      "ssh host printenv | grep TOKEN",
      "bash x.sh | grep TOKEN",
      "cat .env | grep TOKEN",
      "cat /proc/1/environ | grep TOKEN",
      "cat < /proc/1/environ | grep -a TOKEN",
      "cat ~/.git-credentials | grep github",
      "git config -l | grep token",
      "ls $(env) | grep TOKEN",
      "find . -exec env ';' | grep TOKEN",
      "ls | grep token | env | grep TOKEN",
    ])
      assert.ok(tokenRead(command), command);
  });

  it("changes nothing else", () => {
    assert.equal(withoutTextSearches("ls | grep a; env"), "ls | : ; env");
    assert.equal(withoutTextSearches("env | grep a"), "env | grep a");
  });
});
