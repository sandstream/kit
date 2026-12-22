// A request belongs to one PR, agent, head and base. Only the observer on the
// default branch issues requests. Only a claim by the PR author uses an attempt.
export const agents = ["codex", "claude", "agy"];
const LEASE_MS = 60 * 60 * 1000;
export const LIMIT = 3;
const BOT = "github-actions[bot]";
const NOTICE =
  /^<!-- kit-follow:v1 (ready|request|overdue|blocked|unassigned) (codex|claude|agy|none) (ci|conflict|behind|green) ([a-f0-9]{40}) ([a-f0-9]{40}) ([0-3]) -->/;

function assignment(pr) {
  const labels = pr.labels.nodes.map(({ name }) => name.toLowerCase());
  if (labels.includes("kit:off") || pr.labels.pageInfo.hasNextPage) return null;
  const owners = agents.filter((agent) => labels.includes(`kit:${agent}`));
  if (owners.length) return owners.length === 1 ? owners[0] : "none";
  const declared = pr.body?.match(/^<!-- kit-agent: (codex|claude|agy) -->\r?$/m);
  if (declared) return declared[1];
  const prefix = pr.headRefName.split("/")[0].toLowerCase();
  if (prefix === "antigravity") return "agy";
  return agents.includes(prefix) ? prefix : "none";
}

function eligible(pr, repo) {
  return !(
    pr.state !== "OPEN" ||
    pr.isDraft ||
    pr.baseRefName !== pr.defaultBranch ||
    pr.headRepository?.nameWithOwner.toLowerCase() !== repo.toLowerCase() ||
    !["OWNER", "MEMBER", "COLLABORATOR"].includes(pr.authorAssociation) ||
    !pr.author?.login ||
    pr.headRefName === pr.defaultBranch
  );
}

const FAILED = ["FAILURE", "ERROR", "TIMED_OUT", "CANCELLED", "STARTUP_FAILURE", "ACTION_REQUIRED"];

// The names of the failed checks in a status rollup, or null when the list is incomplete.
export function failedChecks(rollup) {
  const contexts = rollup?.contexts;
  if (!Array.isArray(contexts?.nodes) || contexts.pageInfo?.hasNextPage !== false) return null;
  return contexts.nodes
    .filter((node) => FAILED.includes(node?.conclusion ?? node?.state))
    .map((node) => node.name ?? node.context);
}

// A PR whose every failed check also failed on the default branch has nothing an agent can
// repair on the PR branch. Unknown or incomplete lists count as the PR's own failure.
export function failsOnlyLikeBase(pr) {
  const head = failedChecks(pr.commits.nodes[0]?.commit?.statusCheckRollup);
  const base = failedChecks(pr.baseRollup);
  return Boolean(head?.length && base && head.every((name) => base.includes(name)));
}

/** Whether the PR is still this agent's at the head and branch it claimed. The base may have moved. */
export function heldBy(pr, repo, agent, head, branch) {
  return (
    eligible(pr, repo) &&
    assignment(pr) === agent &&
    pr.headRefOid === head &&
    pr.headRefName === branch
  );
}

export function inspect(pr, repo) {
  if (!eligible(pr, repo)) return null;
  const agent = assignment(pr);
  const head = pr.headRefOid;
  const base = pr.baseRefOid;
  const commit = pr.commits.nodes[0]?.commit;
  if (!agent || ![head, base].every((sha) => /^[a-f0-9]{40}$/.test(sha)) || commit?.oid !== head) {
    return null;
  }
  const task = { agent, head, base };
  if (pr.mergeable === "CONFLICTING") return { ...task, reason: "conflict" };
  if (pr.mergeable !== "MERGEABLE") return null;
  const state = commit.statusCheckRollup?.state;
  if (["FAILURE", "ERROR"].includes(state)) {
    return failsOnlyLikeBase(pr) ? null : { ...task, reason: "ci" };
  }
  if (state !== "SUCCESS") return null;
  if (pr.mergeStateStatus === "BEHIND") return { ...task, reason: "behind" };
  if (["UNKNOWN", "DIRTY"].includes(pr.mergeStateStatus)) return null;
  return { ...task, reason: "green" };
}

function readNotice(comment, last) {
  const match = NOTICE.exec(comment.body);
  if (!match) return last;
  const [, kind, agent, reason, head, base, count] = match;
  const attempts = Number(count);
  const notice = {
    id: comment.id,
    created: comment.created_at,
    kind,
    agent,
    reason,
    head,
    base,
    attempts,
  };
  // A reminder may cross a claim in flight. It never creates a new slot.
  if (
    matches(notice, last) &&
    attempts === last.attempts &&
    ["request", "overdue"].includes(kind)
  ) {
    return kind === "overdue" ? { ...last, kind } : last;
  }
  return notice;
}

// GitHub lists issue comments by increasing ID. The first claim by the author wins.
export function history(comments, author) {
  let last;
  for (const comment of comments) {
    const { id, body, user, created_at: created } = comment;
    if (user?.login === BOT) {
      last = readNotice(comment, last);
      continue;
    }
    if (!last || last.claim || user?.login !== author) continue;
    if (
      ["request", "overdue"].includes(last.kind) &&
      body.startsWith(`<!-- kit-claim:v1 ${last.id} -->`)
    ) {
      last.claim = { id, created, finished: body.endsWith("<!-- kit-attempt-ended -->") };
    }
  }
  return last;
}

function expired(created, now) {
  return now - Date.parse(created) >= LEASE_MS;
}

export function matches(task, last) {
  return (
    task &&
    last &&
    ["request", "overdue"].includes(last.kind) &&
    task.agent === last.agent &&
    task.head === last.head &&
    task.base === last.base &&
    task.reason === last.reason
  );
}

// New commits can be failed repair attempts. Reset only after green or after
// a person pushes a correction to an already escalated PR.
function attemptCount(last, sameHead, now) {
  if (!last) return 0;
  if (last.kind === "blocked") return sameHead ? null : 0;
  if (!last.claim) return last.attempts;
  if (sameHead && !last.claim.finished && !expired(last.claim.created, now)) return null;
  return last.attempts + 1;
}

function request(task, last, attempts, now) {
  if (task.agent === "none") {
    if (last?.kind === "unassigned" && last.head === task.head) return null;
    return { ...task, kind: "unassigned", attempts };
  }
  if (matches(task, last) && !last.claim) {
    if (last.kind === "overdue" || !expired(last.created, now)) return null;
    return { ...task, kind: "overdue", attempts };
  }
  return { ...task, kind: "request", attempts };
}

export function decide(task, last, now = Date.now()) {
  if (!task) return null;
  const sameHead = last?.head === task.head;
  if (task.reason === "green") {
    if (task.agent === "none" && !last) return null;
    if (sameHead && last.kind === "ready") return null;
    return { ...task, kind: "ready", attempts: 0 };
  }
  const attempts = attemptCount(last, sameHead, now);
  if (attempts === null) return null;
  if (attempts >= LIMIT) return { ...task, kind: "blocked", attempts: LIMIT };
  return request(task, last, attempts, now);
}

export function render(notice, author, number) {
  const { kind, agent, reason, head, base, attempts } = notice;
  const marker = `<!-- kit-follow:v1 ${kind} ${agent} ${reason} ${head} ${base} ${attempts} -->`;
  const cause = {
    conflict: "The branch conflicts with the default branch.",
    behind: "GitHub requires a branch update.",
    ci: "Checks failed. See the Checks tab.",
    green: "Checks passed and GitHub reports no merge conflict.",
  }[reason];
  const message = {
    request: `Queued repair ${attempts + 1} of ${LIMIT} for ${agent}.`,
    overdue: `@${author} The ${agent} worker has not claimed this repair in an hour. Check its schedule and login. The repair remains queued.`,
    unassigned: `@${author} Select one worker with the label kit:codex, kit:claude or kit:agy.`,
    ready: `@${author} Ready for your review.`,
    blocked: `@${author} Three repair attempts ended without a green result. Inspect the checks and worker logs. A new commit restarts repairs.`,
  }[kind];
  return `${marker}\nKit PR #${number} at ${head.slice(0, 12)}. ${cause} ${message}`;
}
