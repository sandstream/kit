/**
 * GitHub actions an agent's token reaches, which the person decides on.
 *
 * `gate-bash` refuses `git push origin main`, yet `gh pr merge --admin` lands the same change on
 * the default branch past the review, and passed with exit 0. So did changing a repository secret
 * or variable, running or switching off a workflow, and printing or replacing the token itself
 * (kit-research `agent-vm-yolo-herdr-paseo-vs-kit`). A scoped token allows all of them; that the
 * token allows an action does not make it the agent's decision. The gate names the action and asks
 * the agent to hand it to the person, except where the agent has a safe step of its own: a merge
 * (leave the pull request open and report it ready) and the token (call `gh` directly).
 *
 * Refused: every `gh pr merge` (plain, `--auto` and `--admin`: each lands or queues a change on the
 * base branch), `gh secret set|delete`, `gh variable set|delete`, `gh workflow run|enable|disable`,
 * `gh auth token|refresh|login|switch`, `gh auth status --show-token`, an alias that expands to one
 * of these, and the same writes through `gh api`: a non-GET request to a pull request's `/merge`,
 * `/merges`, its `ccr/auto_merge`, a `secrets` or `variables` path, a workflow's `dispatches|enable|disable` or a
 * repository `dispatches`, and the GraphQL merge mutations.
 *
 * Access changes are refused too (kit-research `ncsc-se-ai-assisted-attacks-vs-kit`: NCSC puts a
 * person before "changes of permissions"): a non-GET `gh api` request to a branch's `protection`,
 * a repository's or organization's `rulesets`, `collaborators/<user>`, a repository's deploy `keys`,
 * `user/keys`, `teams/<team>/repos/<owner>/<repo>`, `orgs/<org>/members` or `memberships`, a
 * `PATCH repos/<owner>/<repo>` that sets `visibility`, `private`, `default_branch` or
 * `security_and_analysis` (or whose body is a file kit cannot read), `gh repo edit` with
 * `--visibility`, `--default-branch` or a security setting, `gh repo deploy-key add|delete` and
 * `gh ssh-key add|delete`.
 *
 * Removing what others depend on is refused as well (kit-research `sonnet-builder-flow-vs-kit`:
 * `gh repo delete --yes` passed with exit 0): `gh repo delete|archive`, `gh release
 * delete|delete-asset`, and through `gh api` a `DELETE` of a repository, a release, a release asset or
 * the `main`/`master` ref, and a repository `transfer`. A topic branch's ref stays the agent's to delete.
 * Not read: other forges' CLIs (`glab`, `tea`) and the same requests sent with curl.
 *
 * So is a push to the default branch sent as an API request (`gh-token-actions-push`).
 *
 * An approval of a pull request is refused as well (`gh-token-actions-review`): `gh pr review
 * --approve`, and the same through `gh api`, also when kit cannot read the review's event.
 *
 * Allowed: `gh pr review --comment|--request-changes`, reads (`gh api` GETs, `gh pr view|list|checks`, `gh run view`, `gh secret list`) and
 * `gh pr create`, which is how an agent hands work over.
 *
 * Read without execution, through the carriers in `gate-bash-carriers`.
 */
import { readThroughCarriers } from "./gate-bash-carriers.js";
import { apiPushesDefault, graphqlPushesDefault } from "./gh-token-actions-push.js";
import {
  apiReviewApproves,
  graphqlReviewApproves,
  reviewFlagApproves,
} from "./gh-token-actions-review.js";
import { bin } from "./install-gate-hooks.js";
import { shellWords, shellWordValue } from "./install-gate-words.js";
import { NEXT_STEPS, type Refusal, type RefusalClass } from "./install-gate-next-step.js";

/** What was caught: the class of action, and the command as the refusal names it. */
export interface GhTokenAction {
  kind: RefusalClass;
  named: string;
}

const MERGE = "merges into the base branch";
const APPROVE = "approves a pull request";
const PUSH = "push to the default branch";
const SECRET = "changes a secret";
const VARIABLE = "changes a configuration variable";
const WORKFLOW = "runs or switches a workflow";
const TOKEN = "reads or replaces the GitHub token";
const ACCESS = "changes who can access or change the repository";
const REMOVE = "deletes or hands over a repository or release";

const SUBCOMMANDS = new Map<string, Map<string, RefusalClass>>([
  [
    "secret",
    new Map([
      ["set", SECRET],
      ["delete", SECRET],
      ["remove", SECRET],
    ]),
  ],
  [
    "variable",
    new Map([
      ["set", VARIABLE],
      ["delete", VARIABLE],
      ["remove", VARIABLE],
    ]),
  ],
  [
    "workflow",
    new Map([
      ["run", WORKFLOW],
      ["enable", WORKFLOW],
      ["disable", WORKFLOW],
    ]),
  ],
  [
    "auth",
    new Map([
      ["token", TOKEN],
      ["refresh", TOKEN],
      ["login", TOKEN],
      ["switch", TOKEN],
    ]),
  ],
  [
    "release",
    new Map([
      ["delete", REMOVE],
      ["delete-asset", REMOVE],
    ]),
  ],
  [
    "ssh-key",
    new Map([
      ["add", ACCESS],
      ["delete", ACCESS],
    ]),
  ],
]);

// Options that take a separate value, before or between `gh`'s command words.
const GH_VALUE_OPTIONS = new Set(["-R", "--repo", "--hostname"]);
// `gh api` options that take a separate value.
const API_VALUE_OPTIONS = new Set([
  "-X",
  "--method",
  "-H",
  "--header",
  "-f",
  "--raw-field",
  "-F",
  "--field",
  "--input",
  "-q",
  "--jq",
  "-t",
  "--template",
  "--hostname",
  "--cache",
  "-p",
  "--preview",
]);
const API_BODY = /^(-[fF]|--field|--raw-field|--input)(=|$)|^-[fF]./;

// REST paths that write a GitHub-layer setting when the method is not GET.
const API_WRITES: Array<[RegExp, RefusalClass]> = [
  [/^repos\/[^/]+\/[^/]+\/pulls\/[^/]+\/merge$/, MERGE],
  [/^repos\/[^/]+\/[^/]+\/merges$/, MERGE],
  [/^repos\/[^/]+\/[^/]+\/pulls\/[^/]+\/ccr\/auto_merge$/, MERGE],
  [/^(repos|orgs|user|organizations|repositories)\/.*\/secrets(\/|$)/, SECRET],
  [/^(repos|orgs|organizations|repositories)\/.*\/variables(\/|$)/, VARIABLE],
  [/^repos\/[^/]+\/[^/]+\/actions\/workflows\/[^/]+\/(dispatches|enable|disable)$/, WORKFLOW],
  [/^repos\/[^/]+\/[^/]+\/dispatches$/, WORKFLOW],
  [/^repos\/[^/]+\/[^/]+\/branches\/.+\/protection(\/|$)/, ACCESS],
  [/^(repos\/[^/]+\/[^/]+|orgs\/[^/]+)\/rulesets(\/|$)/, ACCESS],
  [/^repos\/[^/]+\/[^/]+\/collaborators\/[^/]+$/, ACCESS],
  [/^repos\/[^/]+\/[^/]+\/keys(\/|$)/, ACCESS],
  [/^user\/keys(\/|$)/, ACCESS],
  [/(^|\/)teams\/[^/]+\/repos\//, ACCESS],
  [/^orgs\/[^/]+\/(members|memberships)\//, ACCESS],
];
// `PATCH repos/<owner>/<repo>` fields that change visibility, the default branch or security.
const REPO_ROOT = /^repos\/[^/]+\/[^/]+$/;
const REPO_ACCESS_FIELD = /^(visibility|private|default_branch|security_and_analysis)(\[|=|$)/;
// `gh repo edit` flags that change visibility, the default branch or security settings.
const REPO_EDIT_ACCESS =
  /^--(visibility|default-branch|enable-advanced-security|enable-secret-scanning|enable-secret-scanning-push-protection)(=|$)/;
// What removes a repository, a release or its main branch, or gives the repository away.
const API_DELETES =
  /^repos\/[^/]+\/[^/]+(\/(releases\/(assets\/)?[^/]+|git\/refs\/heads\/(main|master)))?$/;
const API_TRANSFER = /^repos\/[^/]+\/[^/]+\/transfer$/;
const GRAPHQL_MERGE = /\b(mergePullRequest|enablePullRequestAutoMerge|mergeBranch)\b/;

const hit = (kind: RefusalClass, named: string): GhTokenAction => ({ kind, named });

/** Command words, without options and the values of `GH_VALUE_OPTIONS`. */
function commandWords(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length && args[i] !== "--"; i++) {
    const a = args[i]!;
    if (GH_VALUE_OPTIONS.has(a)) i++;
    else if (!a.startsWith("-")) out.push(a);
  }
  return out;
}

/** The request method `gh api` would send: `-X`, else POST with a body, else GET. */
function apiMethod(args: string[]): string {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-X" || a === "--method") return (args[i + 1] ?? "").toUpperCase();
    const glued = /^(?:-X=?|--method=)(.+)$/.exec(a);
    if (glued) return glued[1]!.toUpperCase();
  }
  return args.some((a) => API_BODY.test(a)) ? "POST" : "GET";
}

/** The endpoint, without a scheme and host, a leading `/`, a query or a trailing `/`. */
function apiEndpoint(args: string[]): string {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (API_VALUE_OPTIONS.has(a)) i++;
    else if (!a.startsWith("-"))
      return a
        .replace(/^https?:\/\/[^/]+\//i, "")
        .replace(/[?#].*$/, "")
        .replace(/^\/+|\/+$/g, "");
  }
  return "";
}

/** The `key=value` fields of a `gh api` body (`-f`, `-F`, `--field`, `--raw-field`). */
function apiFields(args: string[]): string[] {
  const fields: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (/^(-[fF]|--field|--raw-field)$/.test(a)) fields.push(args[++i] ?? "");
    else if (/^--(raw-)?field=/.test(a)) fields.push(a.slice(a.indexOf("=") + 1));
    else if (/^-[fF]./.test(a)) fields.push(a.slice(2));
  }
  return fields;
}

/** A repository PATCH that changes visibility, the default branch or security, or one kit cannot read. */
function repoSettingsPatch(endpoint: string, method: string, args: string[]): boolean {
  if (method !== "PATCH" || !REPO_ROOT.test(endpoint)) return false;
  const unread = args.some((a) => a === "--input" || a.startsWith("--input="));
  return unread || apiFields(args).some((f) => REPO_ACCESS_FIELD.test(f));
}

const removes = (endpoint: string, method: string): boolean =>
  method === "DELETE" ? API_DELETES.test(endpoint) : API_TRANSFER.test(endpoint);

function graphqlAction(request: Parameters<typeof graphqlReviewApproves>[0]): GhTokenAction | null {
  const { args } = request;
  if (args.some((a) => GRAPHQL_MERGE.test(a))) return hit(MERGE, "gh api graphql (merge)");
  if (graphqlPushesDefault(args)) return hit(PUSH, "gh api graphql (a commit or a moved branch)");
  return graphqlReviewApproves(request) ? hit(APPROVE, "gh api graphql (review)") : null;
}

function apiAction(args: string[]): GhTokenAction | null {
  const endpoint = apiEndpoint(args);
  const request = { endpoint, fields: apiFields(args), args };
  if (endpoint === "graphql") return graphqlAction(request);
  const method = apiMethod(args);
  if (method === "GET" || method === "HEAD") return null;
  const kind =
    API_WRITES.find(([path]) => path.test(endpoint))?.[1] ??
    (removes(endpoint, method) ? REMOVE : undefined) ??
    (repoSettingsPatch(endpoint, method, args) ? ACCESS : undefined) ??
    (apiPushesDefault({ ...request, method }) ? PUSH : undefined) ??
    (apiReviewApproves(request) ? APPROVE : undefined);
  return kind ? hit(kind, `gh api -X ${method} ${endpoint}`) : null;
}

/** `gh repo delete|archive`, `gh repo edit` with an access flag, and `gh repo deploy-key add|delete`. */
function repoAction(words: string[], args: string[]): GhTokenAction | null {
  const [, sub = "", action = ""] = words;
  if (sub === "delete" || sub === "archive") return hit(REMOVE, `gh repo ${sub}`);
  if (sub === "deploy-key" && (action === "add" || action === "delete"))
    return hit(ACCESS, `gh repo deploy-key ${action}`);
  const flag = sub === "edit" ? args.find((a) => REPO_EDIT_ACCESS.test(a)) : undefined;
  return flag ? hit(ACCESS, `gh repo edit ${flag.split("=")[0]}`) : null;
}

/** `gh alias set <name> <expansion>`: the expansion runs as gh arguments, or as a shell command. */
function aliasAction(args: string[]): GhTokenAction | null {
  const [, , , expansion] = commandWords(args); // alias set <name> <expansion>
  if (!expansion) return null;
  if (args.includes("--shell") || args.includes("-s")) return ghTokenAction(expansion);
  return ghArgsAction(shellWords(expansion).map(shellWordValue));
}

/** `gh pr merge`, and `gh pr review` that approves. */
function prAction(sub: string, args: string[]): GhTokenAction | null {
  if (sub === "merge")
    return hit(MERGE, `gh pr merge${args.includes("--admin") ? " --admin" : ""}`);
  return sub === "review" && reviewFlagApproves(args)
    ? hit(APPROVE, "gh pr review --approve")
    : null;
}

/** The action in one `gh` argument list, or null. */
function ghArgsAction(args: string[]): GhTokenAction | null {
  const words = commandWords(args);
  const [group = "", sub = ""] = words;
  if (group === "repo") return repoAction(words, args);
  if (group === "pr") return prAction(sub, args);
  if (group === "api") return apiAction(args.slice(args.indexOf("api") + 1));
  if (group === "alias" && sub === "set") return aliasAction(args);
  if (group === "auth" && sub === "status" && args.some((a) => a === "--show-token" || a === "-t"))
    return hit(TOKEN, "gh auth status --show-token");
  const kind = SUBCOMMANDS.get(group)?.get(sub);
  return kind ? hit(kind, `gh ${group} ${sub}`) : null;
}

/** The GitHub action in `command` that the person decides on, or null. Pure. */
export function ghTokenAction(command: string | readonly string[]): GhTokenAction | null {
  return readThroughCarriers(command, {
    isTarget: (word) => bin(word) === "gh",
    read: (_head, args) => ghArgsAction(args),
  });
}

/**
 * The refusal: the action and its class. A merge, an approval and the token itself have an agent
 * step of their own (leave the pull request open; comment; call `gh` directly), which `gate-bash` prints after this
 * reason; the other classes have none, so the reason hands them to the person.
 */
function ghTokenActionReason(found: GhTokenAction): string {
  const caught = `acts on GitHub with the session's token: ${found.kind} (${found.named})`;
  if (found.kind === PUSH) return `${caught} (fail-closed)`;
  if ("agent" in NEXT_STEPS[found.kind]) {
    return (
      `${caught}; that the token allows it does not make it the agent's decision, as with a push ` +
      "to the default branch (fail-closed)"
    );
  }
  return (
    `${caught}. Hand it to the ` +
    "person and ask them to run it themselves; that the token allows it does not make it the " +
    "agent's decision, as with a push to the default branch (fail-closed)"
  );
}

/** The gate's refusal for `decideBashGate`, read from the command with data-only here-documents removed. */
export function ghTokenRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const found = [heredocs.command, ...heredocs.expansions]
    .map((c) => ghTokenAction(c))
    .find(Boolean);
  return found ? { reason: ghTokenActionReason(found), refusal: found.kind } : null;
}
