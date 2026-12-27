/**
 * Deploy commands `gate-bash` refuses: a production deploy, and a preview deploy of Vercel, Netlify
 * or Cloudflare Pages. Split from `install-gate-irreversible.ts`, which reads them. Mobile store
 * submissions and over-the-air updates are in `install-gate-stores.ts`.
 *
 * kit-research `100x-engineer-skill-vs-kit` measured `wrangler pages deploy --branch preview`
 * refused as a "production deploy" while `vercel` and `netlify deploy` previews passed. The owner
 * chose (2026-12-13, the ADR-0012 direction) to hold previews too: a preview publishes the build at
 * a URL outside the machine. Its refusal names it a preview, never production. Since 2026-12-26, as
 * a trial, the hook asks the person about a preview instead (ADR-0010): it reads the command with
 * `notingPreviews`, so every other refusal in the same command still comes first.
 *
 * Read without execution. Pure.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { RefusalClass } from "./install-gate-next-step.js";
import { STORES } from "./install-gate-stores.js";
import { flagValue } from "./utils/flags.js";

/** What was caught: the refusal class and the command as the refusal names it. */
export interface DeployHit {
  kind: RefusalClass;
  named: string;
  /** Its own refusal text, where the class's shared text does not fit. */
  reason?: string;
}

type Check = (args: string[]) => DeployHit | null;

const DEPLOY = "production deploy";
export const PREVIEW = "deploy (preview)";

const hit = (kind: RefusalClass, named: string): DeployHit => ({ kind, named });

const noting = new AsyncLocalStorage<Set<string>>();

/** Run `work` with previews noted instead of refused; `previews` names each one, in order. */
export async function notingPreviews<T>(
  work: () => Promise<T>,
): Promise<{ result: T; previews: string[] }> {
  const previews = new Set<string>();
  return { result: await noting.run(previews, work), previews: [...previews] };
}

/** A preview deploy: a hit, or a note where the person is asked about it. */
function preview(named: string): DeployHit | null {
  const notes = noting.getStore();
  if (!notes) return hit(PREVIEW, named);
  notes.add(named);
  return null;
}

/** What the person is asked. Where nobody can answer, the refusal is `previewReason`. */
export function previewQuestion(named: string): string {
  return (
    `${PREVIEW} (${named}) publishes the build at a URL outside the machine, where others can open ` +
    "it. Approve it only if you want that build online now"
  );
}

/** A preview can be deleted, so its refusal says it leaves the machine, not that it is final. */
export function previewReason(named: string): string {
  return (
    `leaves the machine: ${PREVIEW} (${named}). Ask the person to run it themselves; a preview ` +
    "deploy publishes the build at a URL outside the machine, and an agent does not run it (fail-closed)"
  );
}

/** Non-option arguments; everything after `--` is one. */
function positionals(args: string[]): string[] {
  const end = args.indexOf("--");
  const before = (end < 0 ? args : args.slice(0, end)).filter((a) => !a.startsWith("-"));
  return end < 0 ? before : [...before, ...args.slice(end + 1)];
}

const first = (args: string[]) => positionals(args)[0] ?? "";
const dryRun = (args: string[]) => args.includes("--dry-run");

/** Deploy CLIs by command name, each with the check of its arguments. */
export const DEPLOYS = new Map<string, Check>([
  ["vercel", vercelDeploy],
  ["fly", (a) => (first(a) === "deploy" ? hit(DEPLOY, "fly deploy") : null)],
  ["flyctl", (a) => (first(a) === "deploy" ? hit(DEPLOY, "flyctl deploy") : null)],
  ["netlify", netlifyDeploy],
  ["wrangler", wranglerDeploy],
  ["railway", (a) => (first(a) === "up" ? hit(DEPLOY, "railway up") : null)],
  ["firebase", (a) => (first(a) === "deploy" ? hit(DEPLOY, "firebase deploy") : null)],
  ...STORES,
]);

// Vercel subcommands that deploy nothing. Any other first word is the directory to deploy.
const VERCEL_COMMANDS = new Set(
  (
    "alias bisect blob build cache certs dev dns domains env git help init inspect install " +
    "integration link list login logout logs ls mcp microfrontends open project projects " +
    "promote pull remove rm rollback switch target teams telemetry whoami"
  ).split(" "),
);
const VERCEL_VALUES = new Set(
  "-A -b -e -m -S -t -Q --archive --build-env --cwd --env --global-config --local-config --meta --regions --scope --target --team --token".split(
    " ",
  ),
);
const HELP = /^(-h|--help|-v|--version)$/;

/** Vercel's arguments without its options and their values. */
function vercelWords(args: string[]): string[] {
  const words: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (VERCEL_VALUES.has(args[i]!)) i++;
    else if (!args[i]!.startsWith("-")) words.push(args[i]!);
  }
  return words;
}

/**
 * `vercel`, `vercel deploy`, `vercel redeploy` and `vercel <dir>` deploy. Without `--prod` (or
 * `--target production`) the deploy is a preview.
 */
function vercelDeploy(args: string[]): DeployHit | null {
  const sub = vercelWords(args)[0];
  if (args.some((a) => HELP.test(a)) || (sub !== undefined && VERCEL_COMMANDS.has(sub))) {
    return null;
  }
  const prod =
    args.some((x) => /^--prod(uction)?(=true)?$/.test(x)) ||
    flagValue(args, "--target") === "production";
  return prod ? hit(DEPLOY, "vercel --prod") : preview("vercel");
}

/** `netlify deploy` is a draft (preview) deploy unless `--prod` says otherwise. */
function netlifyDeploy(args: string[]): DeployHit | null {
  if (first(args) !== "deploy" || args.some((a) => HELP.test(a))) return null;
  return args.some((x) => /^(--prod(=true)?|-p|--prod-if-unlocked)$/.test(x))
    ? hit(DEPLOY, "netlify deploy --prod")
    : preview("netlify deploy");
}

// Pages deploys a branch other than the project's production branch as a preview. kit cannot read
// which branch that is, so only these names, or no branch at all, read as production.
const PRODUCTION_BRANCHES = new Set(["main", "master", "production"]);

function wranglerDeploy(args: string[]): DeployHit | null {
  const words = positionals(args);
  const pages = words[0] === "pages";
  const sub = pages ? words[1] : words[0];
  if ((sub !== "deploy" && sub !== "publish") || dryRun(args)) return null;
  const named = `wrangler ${words.slice(0, pages ? 2 : 1).join(" ")}`;
  const branch = pages ? flagValue(args, "--branch") : undefined;
  if (branch !== undefined && !PRODUCTION_BRANCHES.has(branch)) {
    return preview(`${named} --branch ${branch}`);
  }
  return hit(DEPLOY, named);
}
