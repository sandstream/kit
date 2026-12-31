/** A push to the default branch sent through the GitHub API (kit-research aisoc-vs-kit). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { ghTokenAction } from "./gh-token-actions.js";

const kind = (command: string) => ghTokenAction(command)?.kind ?? null;
const COMMIT = (branch: string) =>
  `createCommitOnBranch(input: {branch: {branchName: "${branch}"}}) { commit { oid } }`;
const PUSH = "push to the default branch";

describe("a push to the default branch through gh api", () => {
  it("is refused in each form", () => {
    const refused = [
      "gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=abc -F force=true",
      "gh api --method=PATCH /repos/o/r/git/refs/heads/master --input body.json",
      "gh api repos/o/r/git/refs -f ref=refs/heads/main -f sha=abc",
      "gh api -X PUT repos/o/r/contents/a.md --input body.json",
      "gh api -X DELETE 'repos/o/r/contents/a.md?branch=main' -f sha=abc",
      // The branch GitHub reads is the last field of that name, or the one in the address itself.
      "gh api repos/o/r/git/refs -f ref=refs/heads/topic -f ref=refs/heads/main -f sha=abc",
      "gh api -X PUT repos/o/r/contents/a.md -f 'message=x?branch=topic' -f content=eA==",
      "gh api -X PUT -f 'message=repos/o/r/contents/a.md?branch=topic' repos/o/r/contents/a.md",
      "gh api -X PUT repos/o/r/contents/a.md -f message=x -f branch=",
      `gh api graphql -f query='mutation { a: ${COMMIT("topic")} b: ${COMMIT("main")} }'`,
      `gh api graphql -f query='mutation { a: ${COMMIT("topic")} b: createCommitOnBranch(input: $b) { commit { oid } } }'`,
      `gh api graphql -f query='mutation($b: String!) { ${COMMIT("$b").replace(/"/g, "")} }' -f b=main`,
      `gh api graphql -f query='mutation { updateRef(input: {refId: "x"}) { ref { id } } }'`,
      `gh api graphql -f query='mutation { createCommitOnBranch(input: {branch: {branchName: "main"}}) { commit { oid } } }'`,
    ];
    for (const c of refused) assert.equal(kind(c), PUSH, c);
  });

  it("is allowed on a topic branch, and a read is", () => {
    const allowed = [
      "gh api -X PATCH repos/o/r/git/refs/heads/topic -f sha=abc",
      "gh api repos/o/r/git/refs -f ref=refs/heads/topic -f sha=abc",
      'gh api -X PUT repos/o/r/contents/a.md -f message=x -f branch="$B"',
      "gh api -X DELETE 'repos/o/r/contents/a.md?branch=topic' -f sha=abc",
      `gh api graphql -f query='mutation { createCommitOnBranch(input: {branch: {branchName: "topic"}}) { commit { oid } } }'`,
      `gh api graphql -f query='mutation($b: String!) { ${COMMIT("$b").replace(/"/g, "")} }' -f b=topic`,
      `gh api graphql -f query="mutation { ${COMMIT("$B").replace(/"/g, '\\"')} }"`,
      "gh api repos/o/r/git/refs/heads/main --jq .object.sha",
      "gh api repos/o/r/git/blobs -f content=x",
    ];
    for (const c of allowed) assert.equal(kind(c), null, c);
  });
});
