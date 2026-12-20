// Read the current head even on a delayed workflow_run. GitHub combines check runs
// and legacy commit statuses, including reruns, in the commit's status rollup.
import { execFileSync } from "node:child_process";

const CONTEXTS = `contexts(first: 100) {
  nodes { ... on CheckRun { name conclusion } ... on StatusContext { context state } }
  pageInfo { hasNextPage }
}`;

const PULL = `
  number state isDraft body author { login } authorAssociation
  headRefName headRefOid baseRefName headRepository { nameWithOwner }
  mergeable mergeStateStatus
  labels(first: 100) { nodes { name } pageInfo { hasNextPage } }
  commits(last: 1) { nodes { commit { oid statusCheckRollup { state ${CONTEXTS} } } } }
`;

// The same rollup on the default branch, to tell a PR's own failure from one main already has.
const BASE = `baseRollup: defaultBranchRef { target { ... on Commit { statusCheckRollup { ${CONTEXTS} } } } }`;

function gh(args, input) {
  const out = execFileSync("gh", args, {
    encoding: "utf8",
    input,
    timeout: 60_000,
    maxBuffer: 32 * 1024 * 1024,
    stdio: ["pipe", "pipe", "inherit"],
  });
  return JSON.parse(out);
}

function originRepo() {
  const url = execFileSync("git", ["remote", "get-url", "origin"], { encoding: "utf8" }).trim();
  const remote =
    /^(?:https:\/\/github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([\w-]+\/[\w.-]+)$/.exec(
      url,
    );
  if (!remote) throw new Error("Expected a GitHub origin");
  return remote[1].replace(/\.git$/, "");
}

export function github(repo) {
  if (!/^[\w-]+\/[\w.-]+$/.test(repo) || [".", ".."].includes(repo.split("/")[1])) {
    throw new Error("Specify a GitHub repository as owner/name");
  }
  const [owner, name] = repo.split("/");
  function query(fields, paginate = false) {
    const document = `query($owner:String!, $name:String!${paginate ? ", $endCursor:String" : ""}) {
      repository(owner:$owner, name:$name) { nameWithOwner defaultBranchRef { name target { oid } } ${fields} }
    }`;
    const args = [
      "api",
      "graphql",
      "-f",
      `query=${document}`,
      "-f",
      `owner=${owner}`,
      "-f",
      `name=${name}`,
    ];
    if (paginate) args.push("--paginate", "--slurp");
    const result = gh(args);
    return (paginate ? result : [result]).map(({ data, errors }) => {
      if (errors || data?.repository?.nameWithOwner.toLowerCase() !== repo.toLowerCase()) {
        throw new Error("Incomplete GitHub response");
      }
      return data.repository;
    });
  }

  return {
    repo,
    open() {
      const pages = query(
        `pullRequests(first:50, after:$endCursor, states:OPEN) {
        nodes { number } pageInfo { hasNextPage endCursor }
      }`,
        true,
      );
      return pages.flatMap((page) => page.pullRequests.nodes.map((pr) => pr.number));
    },
    pull(number) {
      if (!Number.isSafeInteger(number) || number < 1) throw new Error("Invalid PR number");
      const [page] = query(`pullRequest(number:${number}) { ${PULL} } ${BASE}`);
      const pr = page.pullRequest;
      if (!pr || !page.defaultBranchRef) throw new Error("Missing pull request or base");
      // baseRefOid can still refer to the old base on a conflicting PR.
      return {
        ...pr,
        defaultBranch: page.defaultBranchRef.name,
        baseRefOid: page.defaultBranchRef.target.oid,
        baseRollup: page.baseRollup?.target?.statusCheckRollup ?? null,
      };
    },
    comments(number) {
      const path = `repos/${repo}/issues/${number}/comments?per_page=100`;
      return gh(["api", "--paginate", "--slurp", path]).flat();
    },
    comment(number, body) {
      return gh(
        ["api", `repos/${repo}/issues/${number}/comments`, "--input", "-"],
        JSON.stringify({ body }),
      );
    },
    finish(id, body) {
      return gh(
        ["api", "--method", "PATCH", `repos/${repo}/issues/comments/${id}`, "--input", "-"],
        JSON.stringify({ body }),
      );
    },
    viewer() {
      return gh(["api", "user"]).login;
    },
    origin: originRepo,
  };
}
