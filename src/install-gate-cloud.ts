/**
 * Cloud deletions and infrastructure changes with the person's approval turned off: commands that
 * cannot be undone, in the same class as `git push --force` (`install-gate-irreversible`).
 *
 * `gate-bash` passed all of these with exit 0 (kit-research attack-detection-rules-catalog-vs-kit
 * D1, and ncsc-se-ai-assisted-attacks-vs-kit). The eight AWS and SAM shapes are the ones Elastic's
 * *Destructive AWS CLI* rule names: `aws s3 rb`, `aws s3 rm --recursive`,
 * `aws ec2 terminate-instances`, `aws iam delete-user`, `aws cloudtrail stop-logging`,
 * `aws kms schedule-key-deletion`, `aws cloudformation delete-stack` and `sam delete`.
 * `aws rds delete-db-instance` and `delete-db-cluster` were measured passing too (kit-research
 * `claude-code-build-apps-tips-vs-kit`), with or without `--skip-final-snapshot`.
 * `terraform apply` and `terraform destroy` are caught only with `-auto-approve`, which skips
 * terraform's own "Enter a value: yes" question; without it terraform asks the person itself.
 *
 * Allowed on purpose: every read (`aws s3 ls`, `terraform plan`), a single-object `aws s3 rm`, and
 * dry runs (`--dryrun`, `--dry-run`). Cloud keys and administrator grants, also by `gcloud` and
 * `az`, are read in `install-gate-cloud-access`. `gcloud projects delete` and `az group delete` are
 * refused since 2026-12-26 (the owner's decision): each takes everything in the project or the resource
 * group with it. Not covered: other deletions by `gcloud` and `az`, OpenTofu (`tofu`), and approval skipped another way (`TF_CLI_ARGS`, `yes |`,
 * applying a saved plan file). Database drops, resets and flushes given to a database client (`psql -c`,
 * `dropdb`, `redis-cli FLUSHALL`, `prisma migrate reset`, …), `neonctl branches delete` and
 * `kubectl delete namespace` are read in `install-gate-data`.
 */
import {
  AWS_VALUE_OPTIONS,
  AZ_VALUE_OPTIONS,
  cloudAccess,
  GCLOUD_VALUE_OPTIONS,
  leadingWords,
} from "./install-gate-cloud-access.js";
import type { Irreversible } from "./install-gate-irreversible.js";
import type { RefusalClass } from "./install-gate-next-step.js";

const CLOUD_DELETE = "cloud resource deletion";
const IAC_APPROVE = "infrastructure change with approval skipped";

/** The measured AWS deletions, by service. `s3 rm` counts only with `--recursive`. */
const AWS_DELETES = new Map<string, Set<string>>([
  ["s3", new Set(["rb"])],
  ["ec2", new Set(["terminate-instances"])],
  ["iam", new Set(["delete-user"])],
  ["cloudtrail", new Set(["stop-logging"])],
  ["kms", new Set(["schedule-key-deletion"])],
  ["cloudformation", new Set(["delete-stack"])],
  ["rds", new Set(["delete-db-instance", "delete-db-cluster"])],
]);

/** A whole Google Cloud project or Azure resource group. Other deletions there pass. */
function wholeAccount(head: "gcloud" | "az", args: string[]): Irreversible | null {
  if (args.some((a) => a === "--help" || a === "-h")) return null;
  const words =
    head === "gcloud"
      ? leadingWords(args, 3, GCLOUD_VALUE_OPTIONS).filter((w) => !/^(alpha|beta)$/.test(w))
      : leadingWords(args, 2, AZ_VALUE_OPTIONS);
  const named = `${words[0]} ${words[1]}`;
  return named === (head === "gcloud" ? "projects delete" : "group delete")
    ? hit(CLOUD_DELETE, `${head} ${named}`)
    : null;
}

/** Go's `strconv.ParseBool` true spellings, which terraform's flag parser accepts. */
const GO_TRUE = new Set(["1", "t", "T", "TRUE", "true", "True"]);

/** The CLIs this module reads; `install-gate-irreversible` routes their words here. */
export const CLOUD_CLIS = new Set(["aws", "sam", "terraform", "gcloud", "az"]);

const hit = (kind: RefusalClass, named: string): Irreversible => ({ kind, named });

function aws(args: string[]): Irreversible | null {
  const [service = "", operation = ""] = leadingWords(args, 2, AWS_VALUE_OPTIONS);
  if (args.includes("--dryrun") || args.includes("--dry-run")) return null;
  if (AWS_DELETES.get(service)?.has(operation))
    return hit(CLOUD_DELETE, `aws ${service} ${operation}`);
  const recursive = args.includes("--recursive");
  return service === "s3" && operation === "rm" && recursive
    ? hit(CLOUD_DELETE, "aws s3 rm --recursive")
    : null;
}

function sam(args: string[]): Irreversible | null {
  return leadingWords(args, 1)[0] === "delete" ? hit(CLOUD_DELETE, "sam delete") : null;
}

/** `-auto-approve`, `--auto-approve`, or either with `=<true>`. */
function autoApprove(token: string): boolean {
  const [key, value] = token.replace(/^--?/, "-").split(/=(.*)/s);
  return key === "-auto-approve" && (value === undefined || GO_TRUE.has(value));
}

function terraform(args: string[]): Irreversible | null {
  const sub = leadingWords(args, 1)[0] ?? "";
  if (sub !== "apply" && sub !== "destroy") return null;
  return args.some(autoApprove) ? hit(IAC_APPROVE, `terraform ${sub} -auto-approve`) : null;
}

/** The cloud command in `head args` that cannot be undone or that hands out access, or null. */
export function cloudIrreversible(head: string, args: string[]): Irreversible | null {
  const access = cloudAccess(head, args);
  if (access) return access;
  if (head === "aws") return aws(args);
  if (head === "sam") return sam(args);
  if (head === "gcloud" || head === "az") return wholeAccount(head, args);
  return head === "terraform" ? terraform(args) : null;
}
