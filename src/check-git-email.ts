/**
 * Whether the git `user.email` this project commits with is a real-looking address.
 *
 * Every commit publishes its author address, and agents read `git log` and `git blame`, so the
 * address also lands in model context, where an agent can copy it into a request it writes
 * (kit-research `claude-code-account-email-user-agent-vs-kit`). A no-reply address such as
 * GitHub's `<id>+<login>@users.noreply.github.com` keeps commits attributed without either.
 *
 * Reads the effective value (`git config --get user.email` in the project: repo-local over
 * global). No network. The row never prints the address in full, only a masked form.
 */
import type { SecurityCheckResult } from "./security-types.js";
import {
  gitConfigOriginLabel,
  gitConfigValueArgs,
  governedGitEnv,
  parseGitConfigValue,
} from "./git-config-source.js";
import { reportedFindingLabels, validatedFindingLabel } from "./reported-source-evidence.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";

/** Neutral on purpose: the row prints as `<name>: <status>`, so a claim here reads as the finding. */
const NAME = "git user.email no-reply";

/** Hosted no-reply domains: GitHub, GitLab, Codeberg, Bitbucket. */
const NOREPLY_DOMAIN =
  /^(users\.noreply\.github\.com|users\.noreply\.gitlab\.com|noreply\.codeberg\.org|noreply\.bitbucket\.org)$/;
const DOMAIN_PART = /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u;

/** True when an address is a hosted or otherwise obvious no-reply address. Pure. */
export function isNoReply(email: string): boolean {
  const at = email.lastIndexOf("@");
  if (at <= 0) return false;
  const local = email.slice(0, at).toLowerCase();
  const domain = email.slice(at + 1).toLowerCase();
  if (NOREPLY_DOMAIN.test(domain)) return true;
  if (/^no-?reply([+.-]|$)/.test(local)) return true;
  return /^no-?reply\./.test(domain);
}

/** First character, `***`, then `@domain`: enough to recognise, not enough to copy. Pure. */
export function maskEmail(email: string): string {
  const at = email.lastIndexOf("@");
  if (at <= 0) return "***";
  const domain = email.slice(at + 1);
  if (domain.length > 253 || !domain.split(".").every((part) => DOMAIN_PART.test(part)))
    return "***";
  const first = /^[\p{L}\p{N}]/u.exec(email)?.[0] ?? "";
  return `${first}***@${domain}`;
}

type EmailRead =
  | { status: "outside" | "unset" | "unavailable" }
  | { status: "present"; email: string; originFile?: string };

function worktreeScope(inside: ExecResult): "inside" | "outside" | "unavailable" {
  if (!inside.ok) {
    const outside =
      inside.exitCode === 128 &&
      !inside.stdout &&
      /^fatal: not a git repository(?:[ \r\n]|$)/.test(inside.stderr);
    return outside ? "outside" : "unavailable";
  }
  if (inside.stderr) return "unavailable";
  const worktree = inside.stdout.trim();
  if (worktree === "false") return "outside";
  return worktree === "true" ? "inside" : "unavailable";
}

/** Use one selected config record for the address and its origin. */
async function effectiveEmail(root: string, env: NodeJS.ProcessEnv): Promise<EmailRead> {
  const opts = { cwd: root, env, timeout: 10_000, maxBuffer: 64 * 1024 };
  const scope = worktreeScope(
    await execFileNoThrow("git", ["rev-parse", "--is-inside-work-tree"], opts),
  );
  if (scope !== "inside") return { status: scope };

  const got = await execFileNoThrow("git", gitConfigValueArgs("user.email"), opts);
  if (!got.ok) {
    const unset = got.exitCode === 1 && !got.noNumericExitStatus && !got.stdout && !got.stderr;
    return { status: unset ? "unset" : "unavailable" };
  }
  const record = got.stderr ? undefined : parseGitConfigValue(got.stdout);
  if (!record) return { status: "unavailable" };
  const email = record.value.trim();
  return email ? { status: "present", email, originFile: record.originFile } : { status: "unset" };
}

/** One row on the address commits in `root` would carry; none outside a git work tree. */
export async function checkGitEmail(
  root: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<SecurityCheckResult[]> {
  const configuredEnv = { ...governedGitEnv(env), LC_ALL: "C" };
  const read = await effectiveEmail(root, configuredEnv);
  if (read.status === "outside") return [];
  const row = { category: "exposure" as const, name: NAME };
  if (read.status === "unset")
    return [{ ...row, status: "skip", detail: "no git user.email is set" }];
  if (read.status !== "present") {
    return [
      {
        ...row,
        status: "warn",
        severity: "low",
        detail: "Git could not verify the effective user.email setting",
        didNotRun: true,
        scanIncomplete: true,
        evidenceStatus: "unavailable",
      },
    ];
  }
  const { email, originFile } = read;
  const masked = validatedFindingLabel(maskEmail(email)) ?? "***";
  if (masked !== "***" && isNoReply(email)) {
    return [{ ...row, status: "pass", detail: `${masked} (no-reply)` }];
  }
  const origin = gitConfigOriginLabel(root, originFile, configuredEnv);
  const source = origin?.toLowerCase().includes(email.toLowerCase()) ? undefined : origin;
  return [
    {
      ...row,
      status: "warn",
      severity: "low",
      detail: `not a no-reply address (${masked}): every commit publishes it, and agents read git log, so it lands in model context`,
      hasFindings: true,
      expectedReportedFindingCount: 1,
      findingSources: [
        { severity: "low", evidence: reportedFindingLabels(source, "git-user-email-publishable") },
      ],
      suggestion:
        "use your GitHub no-reply address (Settings > Emails): git config user.email <id>+<login>@users.noreply.github.com",
    },
  ];
}
