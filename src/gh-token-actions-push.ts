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

/** An argument without the scheme, host and leading `/` that may stand before the endpoint. */
const ADDRESS = /^(?:https?:\/\/[^/]+)?\/*(.*)$/is;

/** Every value given for a field: `gh` sends the last of a repeated name, and any of them counts here. */
const values = (fields: readonly string[], name: string): string[] =>
  fields.filter((f) => f.startsWith(`${name}=`)).map((f) => f.slice(name.length + 1));

/** No branch named, or one that is, or may be, the default one. */
const mayBeDefault = (branches: readonly string[]): boolean =>
  branches.length === 0 || branches.some((b) => b === "" || DEFAULT.test(b));

/** Whether a non-GET REST request changes the default branch. */
export function apiPushesDefault({ endpoint, method, fields, args }: ApiRequest): boolean {
  if (REF.test(endpoint)) return method !== "DELETE"; // a delete has a refusal of its own
  if (NEW_REF.test(endpoint)) return values(fields, "ref").some((ref) => DEFAULT.test(ref));
  if (!CONTENTS.test(endpoint)) return false;
  // Only the address has a query: the same text in a commit message names no branch.
  const address = args.find((a) => ADDRESS.exec(a)?.[1]?.startsWith(endpoint)) ?? "";
  const query = /[?&]branch=([^&#]*)/.exec(address)?.[1];
  return mayBeDefault([...values(fields, "branch"), ...(query === undefined ? [] : [query])]);
}

/** The branches one mutation names; a GraphQL variable (`$b`, without quotes) is read from the fields. */
function namedBranches(mutation: string, args: readonly string[]): string[] {
  const names = mutation.matchAll(
    /\b(?:branchName|branch)["'\\]*\s*[:=]\s*(["'\\]*)([^\s"'\\,{})]+)/g,
  );
  return [...names].flatMap(([, quote, name]) =>
    quote === "" && name!.startsWith("$") ? values(args, name!.slice(1)) : [name!],
  );
}

/** Whether a GraphQL request commits to, or moves, a branch that is or may be the default one. */
export function graphqlPushesDefault(args: readonly string[]): boolean {
  const text = args.join("\n");
  if (/\bupdateRefs?\b/.test(text)) return true;
  const [, ...mutations] = text.split(/\bcreateCommitOnBranch\b/);
  return mutations.some((mutation) => mayBeDefault(namedBranches(mutation, args)));
}
