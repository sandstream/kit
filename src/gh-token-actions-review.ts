/**
 * An agent approving a pull request, through `gh pr review` or `gh api`.
 *
 * An approval counts towards "a person reviewed this", so it is the person's to give (the owner's
 * decision of 2026-12-21, kit-research `ai-security-fundamentals-vs-kit` and the decision sweep of
 * the same day, A3). A comment and a request for changes are the agent's: neither unlocks a merge.
 *
 * Refused: `gh pr review --approve|-a` (also inside a cluster such as `-ab`), a write to a pull
 * request's `reviews` or `reviews/<id>/events` with the event APPROVE, and the GraphQL mutations
 * `addPullRequestReview` and `submitPullRequestReview` with that event. A review whose event kit
 * cannot read (`--input <file>`, `event=@file`, a shell variable) is refused too: fail closed.
 *
 * Not covered: `gh api graphql --input <file>`, where nothing on the command line says it is a
 * review (the merge mutations have the same limit), and an approval sent with another HTTP client.
 *
 * Allowed: `--comment`, `--request-changes`, a REST review with no event (a pending draft nobody
 * else sees), and every read. The CI review gate (`scripts/agent-review-gate.mjs`) approves as its
 * own bot over the REST API, not through an agent's tool call, so no gate reads it.
 */

// `gh pr review` options that take a separate value, long and short.
const VALUE_OPTIONS = new Set(["--body", "--body-file", "--repo"]);
const SHORT_VALUE_OPTIONS = "bFR";
const FALSE_VALUE = /^(false|f|0)$/i;

/** A short-option word: whether it sets `-a`, and whether its last option takes the next word. */
function shortCluster(word: string): { approve: boolean; takesNext: boolean } {
  let approve = false;
  for (let i = 1; i < word.length; i++) {
    if (SHORT_VALUE_OPTIONS.includes(word[i]!))
      return { approve, takesNext: i === word.length - 1 };
    if (word[i + 1] === "=")
      // `-a=false`: the rest is this option's value
      return { approve: word[i] === "a" && !FALSE_VALUE.test(word.slice(i + 2)), takesNext: false };
    if (word[i] === "a") approve = true;
  }
  return { approve, takesNext: false };
}

/** The same for a long option: `--approve`, `--approve=true`, `--body <text>`. */
function longOption(word: string): { approve: boolean; takesNext: boolean } {
  const [name, value = ""] = word.split("=", 2);
  return {
    approve: name === "--approve" && !FALSE_VALUE.test(value),
    takesNext: VALUE_OPTIONS.has(word),
  };
}

/** Whether `gh pr review <args>` approves. A `--body` value that reads `--approve` is text. Pure. */
export function reviewFlagApproves(args: readonly string[]): boolean {
  for (let i = 0; i < args.length && args[i] !== "--"; i++) {
    const a = args[i]!;
    if (!a.startsWith("-")) continue;
    const { approve, takesNext } = a.startsWith("--") ? longOption(a) : shortCluster(a);
    if (approve) return true;
    if (takesNext) i++;
  }
  return false;
}

/** The review events an agent may send; every other value is APPROVE or one kit cannot read. */
const AGENT_EVENTS = /^(COMMENT|REQUEST_CHANGES|PENDING)$/i;
const REVIEW_PATH = /^(repos\/[^/]+|repositories)\/[^/]+\/pulls\/[^/]+\/reviews(\/[^/]+\/events)?$/;
const GRAPHQL_REVIEW = /\b(addPullRequestReview|submitPullRequestReview)\b/;

/** What `gh api` would send, as `gh-token-actions` reads it. */
export interface ApiRequest {
  /** The endpoint without its query. */
  endpoint: string;
  /** The `key=value` body fields. */
  fields: readonly string[];
  /** Every word after `gh api`. */
  args: readonly string[];
}

const hasInputFile = (args: readonly string[]): boolean =>
  args.some((a) => a === "--input" || a.startsWith("--input="));

/** The value of each field named `name`, or `[name]` inside an object; a `$`-built key counts. */
function fieldValues(fields: readonly string[], name: string): string[] {
  const out: string[] = [];
  for (const field of fields) {
    const eq = field.indexOf("=");
    const key = eq < 0 ? field : field.slice(0, eq);
    if (key === name || key.endsWith(`[${name}]`) || /[$`]/.test(key))
      out.push(eq < 0 ? "" : field.slice(eq + 1));
  }
  return out;
}

/** Whether a REST write approves a pull request, or holds a review kit cannot read. Pure. */
export function apiReviewApproves({ endpoint, fields, args }: ApiRequest): boolean {
  if (!REVIEW_PATH.test(endpoint)) return false;
  // GitHub also reads parameters from the query of a write.
  const query = args.flatMap((a) => [...a.matchAll(/[?&]event=([^&#]*)/g)].map((m) => m[1]!));
  const events = [...fieldValues(fields, "event"), ...query];
  return hasInputFile(args) || events.some((e) => !AGENT_EVENTS.test(e));
}

/** Whether a GraphQL call approves a pull request, or sends a review kit cannot read. Pure. */
export function graphqlReviewApproves({ fields, args }: ApiRequest): boolean {
  const query = args.find((a) => GRAPHQL_REVIEW.test(a));
  if (query === undefined) return false;
  const inQuery = [...query.matchAll(/\bevent\s*:\s*(\$?\w+)/g)].map((m) => m[1]!);
  const events = [...inQuery.filter((e) => !e.startsWith("$")), ...fieldValues(fields, "event")];
  for (const variable of inQuery.filter((e) => e.startsWith("$"))) {
    const values = fieldValues(fields, variable.slice(1));
    if (values.length === 0) return true; // declared in the query, sent from somewhere kit cannot see
    events.push(...values);
  }
  // `input: $input` with no event in sight: the whole review is somewhere kit does not read.
  if (events.length === 0 && /\binput\s*:\s*\$/.test(query)) return true;
  return hasInputFile(args) || events.some((e) => !AGENT_EVENTS.test(e));
}
