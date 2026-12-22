import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { decideBashGate } from "./install-gate.js";
import { ghTokenAction } from "./gh-token-actions.js";
import {
  apiReviewApproves,
  graphqlReviewApproves,
  reviewFlagApproves,
} from "./gh-token-actions-review.js";

const APPROVE = "approves a pull request";
const REVIEWS = "repos/o/r/pulls/12/reviews";

// Every one of these passed gate-bash with exit 0 before this module.
const REFUSED = [
  "gh pr review 12 --approve",
  "gh pr review 12 -a",
  "gh pr review --approve=true 12",
  "gh pr review 12 -ab 'looks good'",
  "gh pr review 12 --body 'looks good' --approve",
  "gh pr -R o/r review 12 -a",
  "gh pr review -R o/r -a 12",
  "sh -c 'gh pr review 12 --approve'",
  "gh alias set ok 'pr review --approve'",
  `gh api ${REVIEWS} -f event=APPROVE`,
  `gh api -X POST /${REVIEWS}/ -f body=ok -F event=approve`,
  `gh api --method=post https://api.github.com/${REVIEWS} --raw-field=event=APPROVE`,
  `gh api -X POST '${REVIEWS}?event=APPROVE'`,
  `gh api ${REVIEWS}/99/events -f event=APPROVE`,
  "gh api repositories/1/pulls/12/reviews -f event=APPROVE",
  // An event kit cannot read.
  `gh api ${REVIEWS} --input review.json`,
  `gh api -X POST ${REVIEWS}/99/events --input=-`,
  `gh api ${REVIEWS} -F event=@event.txt`,
  `gh api ${REVIEWS} -f event="$EVENT"`,
  `gh api ${REVIEWS} -f "$FIELD"`,
  `gh api graphql -f query='mutation { addPullRequestReview(input: {pullRequestId: "x", event: APPROVE}) { clientMutationId } }'`,
  `gh api graphql -f query='mutation { submitPullRequestReview(input: {pullRequestReviewId: "x", event: APPROVE}) { clientMutationId } }'`,
  `gh api graphql -f e=APPROVE -f query='mutation($e: PullRequestReviewEvent!) { addPullRequestReview(input: {pullRequestId: "x", event: $e}) { clientMutationId } }'`,
  `gh api graphql -F 'i[event]=APPROVE' -f query='mutation($i: AddPullRequestReviewInput!) { addPullRequestReview(input: $i) { clientMutationId } }'`,
  `gh api graphql -f query='mutation($i: AddPullRequestReviewInput!) { addPullRequestReview(input: $i) { clientMutationId } }'`,
];

const ALLOWED = [
  "gh pr review 12 --comment --body 'two findings'",
  "gh pr review 12 -c -b 'I would not --approve this yet'",
  "gh pr review 12 --comment --body --approve",
  "gh pr review 12 -cb -a",
  "gh pr review 12 --request-changes -F findings.md",
  "gh pr review 12 -r -b 'see comments'",
  "gh pr review 12 --approve=false --comment -b x",
  "gh pr comment 12 --body 'approve this?'",
  "gh issue comment 12 --body-file approve.md",
  `gh api ${REVIEWS}`,
  `gh api ${REVIEWS} --jq '.[] | select(.state=="APPROVED")'`,
  `gh api ${REVIEWS} -f event=COMMENT -f body='event=APPROVE is the owner'`,
  `gh api ${REVIEWS} -f event=REQUEST_CHANGES -F body=@findings.md`,
  `gh api ${REVIEWS} -f body='a pending draft'`,
  `gh api ${REVIEWS}/99/events -f event=COMMENT`,
  "gh api repos/o/r/pulls/12/comments --input comment.json",
  "gh api repos/o/r/issues/12/comments -f body='APPROVE'",
  "gh api repos/o/r/pulls -f title=t -f head=h -f base=main -F body=@body.md",
  `gh api graphql -f query='query { repository(owner: "o", name: "r") { pullRequest(number: 1) { reviews(first: 5) { nodes { state } } } } }'`,
  `gh api graphql -f query='mutation { addPullRequestReview(input: {pullRequestId: "x", event: COMMENT, body: "b"}) { clientMutationId } }'`,
  `gh api graphql -f query='mutation { addPullRequestReviewComment(input: {body: "APPROVE"}) { clientMutationId } }'`,
  "git commit -m 'gh pr review --approve'",
  "grep -rn 'gh pr review --approve' docs",
];

describe("an agent does not approve a pull request", () => {
  for (const command of REFUSED) {
    it(`refuses: ${command}`, () => assert.equal(ghTokenAction(command)?.kind, APPROVE));
  }
  for (const command of ALLOWED) {
    it(`allows: ${command}`, () => assert.equal(ghTokenAction(command), null));
  }
  it("names the agent's own step in gate-bash's refusal", async () => {
    const verdict = await decideBashGate("gh pr review 12 --approve");
    assert.ok(verdict.block && verdict.refusal === APPROVE);
    assert.match(verdict.reason, /approves a pull request \(gh pr review --approve\)/);
    assert.equal((await decideBashGate("gh pr review 12 --comment -b x")).block, false);
  });
});

describe("the review readers", () => {
  it("reads the flags of gh pr review", () => {
    assert.equal(reviewFlagApproves(["-a"]), true);
    assert.equal(reviewFlagApproves(["-ca"]), true);
    assert.equal(reviewFlagApproves(["-a=false"]), false);
    assert.equal(reviewFlagApproves(["-ba"]), false); // the body is "a"
    assert.equal(reviewFlagApproves(["--", "-a"]), false);
  });
  it("reads only a reviews endpoint", () => {
    const fields = ["event=APPROVE"];
    assert.equal(apiReviewApproves({ endpoint: REVIEWS, fields, args: [] }), true);
    assert.equal(apiReviewApproves({ endpoint: "repos/o/r/issues", fields, args: [] }), false);
  });
  it("reads only a review mutation", () => {
    const args = ["query={ viewer { login } }", "e=APPROVE"];
    assert.equal(graphqlReviewApproves({ endpoint: "graphql", fields: args, args }), false);
  });
});

describe("the CI review gate is unaffected", () => {
  it("approves over fetch, not through a gh command an agent gate reads", () => {
    const script = resolve(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "scripts",
      "agent-review-gate.mjs",
    );
    const source = readFileSync(script, "utf-8");
    assert.match(source, /await fetch\(`\$\{API\}\/repos\/\$\{repo\}\/pulls\/\$\{pr\}\/reviews`/);
    assert.doesNotMatch(source, /gh pr review|node:child_process/);
  });
});
