/**
 * A push to the default branch sent as a GitHub API request (kit-research `aisoc-vs-kit`). `gate-bash`
 * refuses `git push origin main`; the same change passed as `gh api -X PATCH …/git/refs/heads/main`,
 * and AiSOC keeps a script that commits this way for when *"`git push` from this machine returns HTTP
 * 403 while the API works"*. No git hook runs on that path either.
 *
 * Refused: a write to the ref of `main` or `master`; a file written or deleted through `contents/`
 * with one of those branches or with none named (GitHub then takes the default branch); and the
 * GraphQL mutations `createCommitOnBranch`, unless it names another branch, and `updateRef(s)`, whose
 * branch is an opaque id. Allowed: the same on a topic branch, and a branch given as a variable. Not
 * seen: a default branch with another name, a body read from a file for a ref that is created, and curl.
 */
interface ApiRequest {
  endpoint: string;
  method: string;
  fields: readonly string[];
  args: readonly string[];
}

const DEFAULT = /^(?:refs\/heads\/)?(?:main|master)$/;
const REPO = String.raw`^repos\/[^/]+\/[^/]+\/`;
const REF = new RegExp(`${REPO}git\\/refs\\/heads\\/(?:main|master)$`);
const NEW_REF = new RegExp(`${REPO}git\\/refs$`);
const CONTENTS = new RegExp(`${REPO}contents\\/.`);

const field = (fields: readonly string[], name: string): string | undefined =>
  fields.find((f) => f.startsWith(`${name}=`))?.slice(name.length + 1);

/** Whether a non-GET REST request changes the default branch. */
export function apiPushesDefault({ endpoint, method, fields, args }: ApiRequest): boolean {
  if (REF.test(endpoint)) return method !== "DELETE"; // a delete has a refusal of its own
  if (NEW_REF.test(endpoint)) return DEFAULT.test(field(fields, "ref") ?? "");
  if (!CONTENTS.test(endpoint)) return false;
  const query = args.map((a) => /[?&]branch=([^&#]+)/.exec(a)?.[1]).find(Boolean);
  const branch = field(fields, "branch") ?? query;
  return branch === undefined || DEFAULT.test(branch);
}

/** Whether a GraphQL request commits to, or moves, a branch that is or may be the default one. */
export function graphqlPushesDefault(args: readonly string[]): boolean {
  const text = args.join("\n");
  if (/\bupdateRefs?\b/.test(text)) return true;
  if (!/\bcreateCommitOnBranch\b/.test(text)) return false;
  const named = /\b(?:branchName|branch)["']?\s*[:=]\s*["']?([^\s"',{})]+)/.exec(text)?.[1];
  return named === undefined || DEFAULT.test(named);
}
