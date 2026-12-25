/**
 * Shell commands that print a forge token or the file that stores one.
 *
 * `gate-bash` refuses `gh auth token` ("reads or replaces the GitHub token", `gh-token-actions`),
 * yet kit-research `uzi-dark-factory-vs-kit` measured exit 0 on `printenv GH_TOKEN`,
 * `cat ~/.git-credentials` and `git config --get credential.helper`, which put the same token, or
 * the means to it, in the agent's transcript. A tool that needs the token reads it itself
 * (`gh`, `git push`, `curl -H "Authorization: Bearer $GITHUB_TOKEN"`), so using it passes; printing
 * it is refused.
 *
 * Refused, for the names in `FORGE_TOKENS`:
 *   - `printenv NAME`, `declare|typeset -p NAME`, and PowerShell `Get-Item|gci|dir env:NAME`;
 *   - an output command (`echo`, `printf`, `cat`, `tee`, `Write-Output`, …) with an argument that
 *     expands the name: `$NAME`, `${NAME}`, `${NAME:-…}`, `$env:NAME`, `%NAME%`;
 *   - a filter that reads standard input (`grep`, `egrep`, `fgrep`, `findstr`, `Select-String`,
 *     with no file operand) whose pattern names a token: a pattern of 4 or more characters that is
 *     part of a name, or one that holds `token` (`env | grep GH_TOKEN`, `printenv | grep -i token`).
 *     What feeds the filter is not read, so the filter alone decides, unless it is plainly the text
 *     of files or of the forge (`ls src | grep token`, `install-gate-text-search`);
 *   - a reader (`cat`, `less`, `head`, `tail`, `grep`, `cp`, `base64`, …, or `<` input) of git's
 *     credential store (`.git-credentials`, `$XDG_CONFIG_HOME/git/credentials`, `~/.config/git/credentials`)
 *     or of the GitHub and GitLab CLIs' token files (`gh/hosts.yml`, `glab-cli/config.yml`);
 *   - `git credential fill`, `git credential-<helper> get`, and `git config` reading a
 *     `credential.*` key (`--get`, `--get-all`, `--get-regexp`, `--get-urlmatch`, `get`, or a key
 *     with no value).
 *
 *   - root-cause variants of the same reads (kit-research `p2patch-variant-repair-vs-kit` measured
 *     each passing before): `sed` and `awk` as such a filter (`env | sed -n /TOKEN/p`,
 *     `awk 'BEGIN{print ENVIRON["GH_TOKEN"]}'`); an inline interpreter (`node -e`, `python3 -c`,
 *     `perl -e`, `ruby -e`, `php -r`, `deno eval`, `bun -e`) whose code prints a name
 *     (`console.log(process.env.GH_TOKEN)`) or names a token file; and `~/.netrc` and
 *     `/proc/<pid>/environ` as token files.
 *   - the same readers, `<` input and inline code on a home credential store (`home-credential-stores`:
 *     SSH private keys, `~/.aws/credentials`, GnuPG, gcloud, Azure, `~/.kube/config` and wallet key
 *     files, the sign-ins of Claude Code and Codex), refused as "reads a credential store" (kit-research `ai-security-fundamentals-vs-kit`). Using the key
 *     (`ssh -i ~/.ssh/id_ed25519 host`) passes.
 *
 * Not refused, on purpose: a bare `env`, `printenv` or `set`, which print every variable (too
 * common to refuse; `printenv >> .env` is refused by `install-gate-exfil`), and a pattern shorter
 * than 4 characters (`env | grep CI`). Inline code that uses a token without printing it
 * (`fetch(url, { headers: { authorization: process.env.GH_TOKEN } })`) passes, as `curl` does;
 * a script file (`node print-token.js`) is not read.
 *
 * Read without execution, through the carriers in `gate-bash-carriers`.
 */
import { readThroughCarriers } from "./gate-bash-carriers.js";
import { ghTokenRefusal } from "./gh-token-actions.js";
import { withoutQuietSearches } from "./install-gate-environ-quiet.js";
import { withoutTextSearches } from "./install-gate-text-search.js";
import { homeCredentialStoreInCode, isHomeCredentialStore } from "./home-credential-stores.js";
import { bin } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";
import { inScriptFile, warnsOnly } from "./install-gate-script-rule.js";
import { shellPipelines } from "./install-gate-words.js";

/**
 * The forge and CI tokens a session may hold. kit had no list of secret environment names to
 * reuse: `utils/redactSecrets` lists the names it does NOT redact, and `secrets-rotate-cli`
 * classifies a name by prefix.
 */
export const FORGE_TOKENS = [
  "GH_TOKEN",
  "GITHUB_TOKEN",
  "GH_ENTERPRISE_TOKEN",
  "GITHUB_ENTERPRISE_TOKEN",
  "GITLAB_TOKEN",
  "CI_JOB_TOKEN",
];

/** What was caught: the command as the refusal names it. */
export interface TokenRead {
  named: string;
  /** A home credential store (a private key or cloud credential), not a forge token. */
  store?: boolean;
  /** Only a filter's pattern names a token: what it reads on standard input is not known. */
  guess?: true;
}

const NAMES = FORGE_TOKENS.join("|");
/** `$NAME`, `${NAME}`, `${NAME:-x}` (not `${#NAME}`, its length), `$env:NAME`, `%NAME%`. */
const EXPANDS = new RegExp(`\\$\\{?!?(?:env:)?(?:${NAMES})(?![A-Za-z0-9_])|%(?:${NAMES})%`, "i");
const ENV_DRIVE = new RegExp(`^env:(?:${NAMES})$`, "i");

export const OUTPUT = new Set([
  "echo",
  "printf",
  "print",
  "cat",
  "tee",
  "write-output",
  "write-host",
])
  .add("write-error")
  .add("out-file")
  .add("set-content")
  .add("add-content");
export const ENV_ITEM = new Set([
  "get-item",
  "gi",
  "get-childitem",
  "gci",
  "dir",
  "ls",
  "get-content",
]);
export const FILTERS = new Set([
  "grep",
  "egrep",
  "fgrep",
  "findstr",
  "select-string",
  "sls",
  "sed",
  "awk",
]);
const READERS = new Set(["cat", "less", "more", "head", "tail", "tac", "nl", "bat", "batcat"])
  .add("grep")
  .add("egrep")
  .add("fgrep")
  .add("rg")
  .add("ag")
  .add("sed")
  .add("awk")
  .add("cut")
  .add("sort")
  .add("strings")
  .add("xxd")
  .add("od")
  .add("hexdump")
  .add("base64")
  .add("jq")
  .add("cp")
  .add("scp")
  .add("rsync")
  .add("type")
  .add("get-content")
  .add("gc")
  .add("select-string")
  .add("findstr")
  .add("vi")
  .add("vim")
  .add("nano");

/** The files that store a forge token, or every variable of a process (`/proc/<pid>/environ`). */
const TOKEN_FILES = String.raw`\.git-credentials|git[\\/]credentials|gh[\\/]hosts\.ya?ml|glab-cli[\\/]config\.ya?ml|[._]netrc|proc[\\/][^\\/\s'"]+[\\/]environ`;
/** A path to a file that stores a forge token. */
const TOKEN_FILE = new RegExp(String.raw`(^|[\\/])(?:${TOKEN_FILES})$`, "i");
/** Whether `path` names a file that stores a forge token (`~/.git-credentials`, `$HOME/.netrc`, …). */
export const isTokenFile = (path: string): boolean => TOKEN_FILE.test(path);
/** The same files, named anywhere inside inline code. */
const TOKEN_FILE_IN_CODE = new RegExp(String.raw`(?:^|[\\/'"\s])(?:${TOKEN_FILES})(?![\w.])`, "i");

/** Interpreters that run inline code, with the flag that introduces it (`deno eval` takes a verb). */
export const INLINE = new Map<string, RegExp>([
  ["node", /^(-e|--eval|-p|--print)$/],
  ["nodejs", /^(-e|--eval|-p|--print)$/],
  ["bun", /^(-e|--eval|-p|--print)$/],
  ["deno", /^eval$/],
  ["python", /^-c$/],
  ["python2", /^-c$/],
  ["python3", /^-c$/],
  ["perl", /^-[a-zA-Z]*[eE]$/],
  ["ruby", /^-[a-zA-Z]*e$/],
  ["php", /^-r$/],
]);
/** A call that writes to standard output or error in one of those languages. */
export const PRINTS =
  /\b(?:console\.(?:log|error|info|warn|debug|dir)|process\.std(?:out|err)\.write|sys\.std(?:out|err)|print|println|printf|puts|say|echo|var_dump|print_r|pp|p)\b/;
const NAMED = new RegExp(String.raw`(?<![A-Za-z0-9_])(?:${NAMES})(?![A-Za-z0-9_])`, "i");

const hit = (named: string, store = false): TokenRead => (store ? { named, store } : { named });
/** A token file or a home credential store, and which: a store read is refused as its own class. */
const readable = (path: string) => isTokenFile(path) || isHomeCredentialStore(path);
const storeHit = (named: string, path: string) => hit(named, !isTokenFile(path));
const options = (args: string[]) => args.filter((a) => a.startsWith("-"));
const operands = (args: string[]) => args.filter((a) => !a.startsWith("-"));

/** A grep pattern piece that names a forge token. */
function namesToken(piece: string): boolean {
  const word = piece.replace(/[\^$\\.*+?()[\]{}]/g, "").toUpperCase();
  if (word.includes("TOKEN")) return true;
  return word.length >= 4 && FORGE_TOKENS.some((n) => n.includes(word));
}

/** The pattern of a grep-like filter and whether it reads standard input. */
export function filterPattern(
  head: string,
  args: string[],
): { pattern: string; stdin: boolean } | null {
  const explicit: string[] = [];
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-e" || a === "--regexp" || a === "-Pattern" || a === "-pattern")
      explicit.push(args[++i] ?? "");
    else if (/^--regexp=/.test(a)) explicit.push(a.slice("--regexp=".length));
    else if (!a.startsWith("-") && !(head === "findstr" && a.startsWith("/"))) rest.push(a);
  }
  const recursive = args.some((a) => /^-[a-zA-Z]*[rR]/.test(a) || a === "--recursive");
  const pattern = explicit.length > 0 ? explicit.join("|") : (rest.shift() ?? "");
  if (!pattern) return null;
  return { pattern, stdin: rest.length === 0 && !recursive };
}

/** A filter on standard input whose pattern names a forge token (`env | grep GH_TOKEN`). */
function filterRead(head: string, args: string[]): TokenRead | null {
  const found = filterPattern(head, args);
  // `grep -q` prints nothing: it only answers whether the name is there.
  const quiet =
    /^[ef]?grep$/.test(head) && args.some((a) => /^(-[A-Za-z]*q[A-Za-z]*|--quiet)$/.test(a));
  if (!found?.stdin || quiet) return null;
  const pieces = found.pattern.split(/\\?\||\s+/);
  return pieces.some(namesToken)
    ? { ...hit(`${head} ${found.pattern} (on standard input)`), guess: true }
    : null;
}

const CONFIG_WRITES =
  /^(--unset|--add$|--replace-all$|--remove-section$|--rename-section$|--edit$|-e$)/;

/** `git config` reading a `credential.*` key: `--get…`, `get`, or a key with no value. */
function configRead(rest: string[]): TokenRead | null {
  const opts = options(rest);
  if (opts.some((o) => CONFIG_WRITES.test(o))) return null;
  const keys = operands(rest);
  const verb = keys[0] === "get";
  const reads = verb || keys.length === 1 || opts.some((o) => o.startsWith("--get"));
  const key = (verb ? keys[1] : keys[0]) ?? "";
  return reads && /cred/i.test(key) ? hit(`git config (reads ${key})`) : null;
}

/** `git credential fill`, `git credential-<helper> get`, `git config` reading `credential.*`. */
function gitRead(args: string[]): TokenRead | null {
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-"))
    i += /^(-C|-c|--git-dir|--work-tree)$/.test(args[i]!) ? 2 : 1;
  const sub = args[i] ?? "";
  const rest = args.slice(i + 1);
  if (sub === "credential" && rest.includes("fill")) return hit("git credential fill");
  if (sub.startsWith("credential-") && rest.includes("get")) return hit(`git ${sub} get`);
  return sub === "config" ? configRead(rest) : null;
}

/** A reader whose operand is a token file. */
function fileRead(head: string, args: string[]): TokenRead | null {
  const file = READERS.has(head) ? args.find(readable) : undefined;
  return file ? storeHit(`${head} ${file}`, file) : null;
}

/** Inline interpreter code that prints a forge token or names a token file. */
function inlineRead(head: string, args: string[]): TokenRead | null {
  const flag = INLINE.get(head);
  const at = flag ? args.findIndex((a) => flag.test(a)) : -1;
  const code = at >= 0 ? (args[at + 1] ?? "") : "";
  if (!code) return null;
  const prints = NAMED.test(code) && (PRINTS.test(code) || /^(-p|--print)$/.test(args[at]!));
  if (prints || TOKEN_FILE_IN_CODE.test(code)) return hit(`${head} ${args[at]} …`);
  return homeCredentialStoreInCode(code) ? hit(`${head} ${args[at]} …`, true) : null;
}

/** `< file` input from a token file, wherever it stands (`while read l; do …; done < ~/.git-credentials`). */
function redirectRead(command: string): TokenRead | null {
  for (const m of command.matchAll(/(?<![<])<(?![<(&])\s*["']?([^\s;&|<>"')]+)/g))
    if (readable(m[1]!)) return storeHit(`< ${m[1]!}`, m[1]!);
  return null;
}

/** A read of the environment by name: `printenv NAME`, `declare -p NAME`, `Get-Item env:NAME`, `echo $NAME`. */
function envRead(head: string, args: string[]): TokenRead | null {
  const named = `${head} ${args.join(" ")}`;
  if (head === "printenv")
    return args.some((a) => FORGE_TOKENS.includes(a.toUpperCase())) ? hit(named) : null;
  if (head === "declare" || head === "typeset")
    return args.some((a) => FORGE_TOKENS.includes(a)) ? hit(named) : null;
  if (ENV_ITEM.has(head) && args.some((a) => ENV_DRIVE.test(a))) return hit(named);
  return OUTPUT.has(head) && args.some((a) => EXPANDS.test(a)) ? hit(named) : null;
}

/** The token read in one command, or null. */
function commandRead(head: string, args: string[]): TokenRead | null {
  if (head === "git") return gitRead(args);
  return (
    envRead(head, args) ??
    fileRead(head, args) ??
    inlineRead(head, args) ??
    (FILTERS.has(head) ? filterRead(head, args) : null)
  );
}

const TARGETS = new Set([
  "git",
  "printenv",
  "declare",
  "typeset",
  ...OUTPUT,
  ...ENV_ITEM,
  ...FILTERS,
  ...READERS,
  ...INLINE.keys(),
]);

/** The forge-token read in `asked`, or null. Pure. */
export function tokenRead(asked: string | readonly string[]): TokenRead | null {
  const command =
    typeof asked === "string" ? withoutTextSearches(withoutQuietSearches(asked)) : asked;
  if (typeof command === "string") {
    const redirected = redirectRead(command);
    if (redirected) return redirected;
  }
  const known = typeof command !== "string" || !inScriptFile() || filtersEnvironment(command);
  return readThroughCarriers(command, {
    isTarget: (word) => TARGETS.has(bin(word)),
    read: (head, args) => {
      const found = commandRead(bin(head), args);
      const unread = !known && found?.guess === true;
      return unread && warnsOnly({ ...tokenRefusal(found), unread }) ? null : found;
    },
  });
}

/** `env | grep …`, `docker exec c env | sed …`, `cat /proc/1/environ | …`: a filter fed the environment. */
const filtersEnvironment = (command: string): boolean =>
  shellPipelines(command).some((stages) =>
    stages
      .slice(0, -1)
      .some((stage) => /(?:^|[\s/"])(?:env|printenv|environ)["']?(?:\s|$)/.test(stage)),
  );

/** The gate's refusal for `decideBashGate`, read from the command with data-only here-documents removed. */
export function tokenReadRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const found = [heredocs.command, ...heredocs.expansions].map((c) => tokenRead(c)).find(Boolean);
  if (!found) return null;
  if (found.store) return credentialStoreRefusal(found.named);
  return tokenRefusal(found);
}

const tokenRefusal = (found: TokenRead): Refusal => ({
  reason:
    `prints a forge token or the file that stores one (${found.named}); the token reaches the ` +
    "transcript and every log of it, as with `gh auth token` (fail-closed)",
  refusal: "reads a forge token",
});

/** The refusal for reading a home credential store (`what` names the command or the tool call). */
export function credentialStoreRefusal(what: string): Refusal {
  return {
    reason:
      `prints or copies a credential store (${what}): a private key, sign-in or cloud credential reaches ` +
      "the transcript and every log of it (fail-closed)",
    refusal: "reads a credential store",
  };
}

/** Every forge-token refusal: gh's own token actions first, then the token reads above. */
export function forgeTokenRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  return ghTokenRefusal(heredocs) ?? tokenReadRefusal(heredocs);
}
