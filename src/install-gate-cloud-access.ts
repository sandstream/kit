/**
 * Long-lived cloud keys and administrator grants, for `gate-bash` (ADR-0012 class 5; the owner's
 * decision of 2026-12-21).
 *
 * `aws iam create-access-key`, `gcloud … add-iam-policy-binding --role roles/owner` and
 * `az role assignment create --role Owner` passed with exit 0, while `gh secret set` and a change to
 * who can access the repository were refused. A key works from anywhere until someone deletes it,
 * and an administrator can make more of both, so neither ends with the session.
 *
 * Refused:
 *   - keys: `aws iam create-access-key|create-login-profile|create-service-specific-credential`,
 *     `gcloud iam service-accounts keys create`, `az ad sp create-for-rbac` and
 *     `az ad sp|app credential reset`;
 *   - grants: `aws iam create-user`; `attach-user|role|group-policy` with `AdministratorAccess` or
 *     `IAMFullAccess`; `put-user|role|group-policy` whose inline text allows every action; a gcloud
 *     binding of an owner or IAM administrator role on a project, folder or organization;
 *     `gcloud … set-iam-policy` there, which replaces every grant from a file; and
 *     `az role assignment create` with Owner or a role that hands out roles, by name or id.
 *   - a role or policy the shell fills in later (`--role "$ROLE"`), since it may be one of these.
 *
 * Passing on purpose: reads, deletions of a key or a grant (`install-gate-cloud` has the deletions
 * kit refuses), narrower roles, short-lived tokens (`aws sts assume-role`), and help.
 *
 * Not covered: a policy document in a file (`file://policy.json`), `add-user-to-group`, IAM Identity
 * Center, a custom role that is an administrator's in all but name, the same call through an SDK,
 * `terraform` or a provider's REST API, and other providers. Read without execution. Pure.
 */
import type { RefusalClass } from "./install-gate-next-step.js";

export interface CloudAccessHit {
  kind: RefusalClass;
  named: string;
  reason: string;
}

/** Global options that take a value, so their value is not read as the service or command. */
export const AWS_VALUE_OPTIONS = new Set([
  "--profile",
  "--region",
  "--output",
  "--endpoint-url",
  "--query",
  "--color",
  "--ca-bundle",
  "--cli-read-timeout",
  "--cli-connect-timeout",
  "--cli-binary-format",
]);
export const GCLOUD_VALUE_OPTIONS = new Set(
  (
    "--project --account --configuration --format --verbosity --billing-project " +
    "--impersonate-service-account --flags-file --access-token-file --iam-account"
  ).split(" "),
);
export const AZ_VALUE_OPTIONS = new Set(["--subscription", "--output", "-o", "--query"]);

/** The first `n` words that are not options, skipping the values of `valueOptions`. */
export function leadingWords(
  args: string[],
  n: number,
  valueOptions: ReadonlySet<string> = new Set<string>(),
): string[] {
  const words: string[] = [];
  for (let i = 0; i < args.length && words.length < n; i++) {
    const a = args[i]!;
    if (!a.startsWith("-")) words.push(a);
    else if (valueOptions.has(a)) i++;
  }
  return words;
}

/** Every value given to `name`, as `--name value` or `--name=value`. */
function valuesOf(args: string[], name: string): string[] {
  return args.flatMap((a, i) => {
    if (a === name) return [args[i + 1] ?? ""];
    return a.startsWith(`${name}=`) ? [a.slice(name.length + 1)] : [];
  });
}

/** A value the shell fills in later (`$ROLE`, a substitution, `%ROLE%`). */
const UNREAD = /[$`%]/;

const key = (named: string): CloudAccessHit => ({
  kind: "creates a long-lived cloud key",
  named,
  reason:
    `leaves the machine: creates a long-lived cloud key (${named}). Ask the person to run it ` +
    "themselves; the key works from anywhere until someone deletes it (fail-closed)",
});

const grant = (named: string): CloudAccessHit => ({
  kind: "changes who can access the cloud account",
  named,
  reason:
    `leaves the machine: changes who can access the cloud account (${named}). Ask the person to ` +
    "run it themselves; an agent does not hand out administrator rights (fail-closed)",
});

/** The grant when one of `values` is an administrator's, or cannot be read. */
function adminGrant(command: string, values: string[], admin: RegExp): CloudAccessHit | null {
  const found = values.find((v) => admin.test(v)) ?? values.find((v) => UNREAD.test(v));
  return found === undefined ? null : grant(`${command} ${found}`);
}

// ── AWS ──────────────────────────────────────────────────────────────────────────────────────

const AWS_KEYS = /^create-(access-key|login-profile|service-specific-credential)$/;
const AWS_ADMIN_POLICY = /:policy\/(AdministratorAccess|IAMFullAccess)$/;
const ALLOWS_EVERY_ACTION = /"Action"\s*:\s*\[?\s*"(\*|iam:\*)"/i;

function aws(args: string[]): CloudAccessHit | null {
  const [service, operation = "", third] = leadingWords(args, 3, AWS_VALUE_OPTIONS);
  if (service !== "iam" || third === "help") return null;
  const command = `aws iam ${operation}`;
  if (AWS_KEYS.test(operation)) return key(command);
  if (operation === "create-user") return grant(command);
  if (/^attach-(user|role|group)-policy$/.test(operation))
    return adminGrant(command, valuesOf(args, "--policy-arn"), AWS_ADMIN_POLICY);
  const inline = /^put-(user|role|group)-policy$/.test(operation);
  return inline && valuesOf(args, "--policy-document").some((d) => ALLOWS_EVERY_ACTION.test(d))
    ? grant(`${command} that allows every action`)
    : null;
}

// ── Google Cloud ─────────────────────────────────────────────────────────────────────────────

const GCLOUD_ADMIN =
  /^roles\/(owner|iam\.securityAdmin|resourcemanager\.(organizationAdmin|folderAdmin|folderIamAdmin|projectIamAdmin))$/;
const GCLOUD_CONTAINER = /^(?:resource-manager )?(?:projects|folders|organizations) (\S+)/;

function gcloud(args: string[]): CloudAccessHit | null {
  const words = leadingWords(args, 6, GCLOUD_VALUE_OPTIONS).filter(
    (w) => !/^(alpha|beta)$/.test(w),
  );
  const text = words.join(" ");
  if (/^iam service-accounts keys create\b/.test(text))
    return key("gcloud iam service-accounts keys create");
  const operation = GCLOUD_CONTAINER.exec(text)?.[1] ?? "";
  const command = `gcloud ${words[0]} ${operation}`;
  if (operation === "add-iam-policy-binding")
    return adminGrant(command, valuesOf(args, "--role"), GCLOUD_ADMIN);
  return operation === "set-iam-policy" ? grant(command) : null;
}

// ── Azure ────────────────────────────────────────────────────────────────────────────────────

/** Owner, User Access Administrator and Role Based Access Control Administrator, and their ids. */
const AZ_ADMIN =
  /^(owner|user access administrator|role based access control administrator)$|(8e3af657-a8ff-443c-a75c-2fe8c4bcb635|18d7d88d-d35e-4fb5-a5c3-7773c20a72d9|f58310d9-a9f6-439a-9e8d-f62e7b41a168)$/i;

function az(args: string[]): CloudAccessHit | null {
  const text = leadingWords(args, 4, AZ_VALUE_OPTIONS).join(" ");
  const made = /^ad (?:sp create-for-rbac|(?:sp|app) credential reset)\b/.exec(text);
  if (made) return key(`az ${made[0]}`);
  return /^role assignment create\b/.test(text)
    ? adminGrant("az role assignment create", valuesOf(args, "--role"), AZ_ADMIN)
    : null;
}

/** The key or grant the cloud command `head args` makes, or null. */
export function cloudAccess(head: string, args: string[]): CloudAccessHit | null {
  if (args.some((a) => a === "--help" || a === "-h")) return null;
  if (head === "aws") return aws(args);
  if (head === "gcloud") return gcloud(args);
  return head === "az" ? az(args) : null;
}
