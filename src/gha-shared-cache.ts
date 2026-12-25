/**
 * A job that runs text or code from outside, and can write a build cache that trusted jobs read.
 *
 * A cached build output is not signed or checked: whoever can write it chooses what a later release
 * build uses (kit-research `anthropic-rattle-vs-kit`; owner decision B326). Reported:
 *
 *   - `cache-mode: write` or `write-only` on a trigger an outsider can start. GitHub gives such runs
 *     read-only access to the default branch's cache unless the workflow asks for more ("These runs
 *     can restore existing caches but cannot create or overwrite them", docs.github.com, dependency
 *     caching reference, read 2026-12-24), so plain `actions/cache` there is not reported.
 *   - a remote build cache (Bazel `--remote_cache`, Turborepo, Nx Cloud, sccache) that the job can
 *     write, on such a trigger, when the job checks out pull-request code or runs an agent.
 *   - on `pull_request`, a Bazel remote cache with uploads on and no secret in the job: a fork's run
 *     gets no secrets, so a cache that asks for one is out of its reach, and one that does not is open.
 *
 * Not read: settings in `.bazelrc`, `turbo.json`, `nx.json` or a script the job calls, and ccache's
 * remote storage. Line scan, no YAML dependency (ADR-0002). Pure.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { OUTSIDER_TRIGGERS, parseSteps, stepAgent } from "./gha-agent-steps.js";
import { at, lineAt } from "./gha-lines.js";
import { bringsPullRequestCode, stripComments, workflowTriggers } from "./gha-pwn.js";
import { parseJobs, type WorkflowJob } from "./gha-skip-gate.js";

const CACHE_RULE = {
  id: "CICD-SEC-9",
  source: "owasp" as const,
  ref: "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-09-Improper-Artifact-Integrity-Validation",
  title: "Improper Artifact Integrity Validation",
};

interface RemoteCache {
  name: string;
  /** The job uses the cache. */
  uses: RegExp;
  /** The job is set to read it only. */
  readOnly: RegExp;
  fix: string;
}

const BAZEL: RemoteCache = {
  name: "Bazel",
  uses: /--remote_cache[= ](?!["']?(?:\s|$))/,
  readOnly: /--noremote_upload_local_results\b|--remote_upload_local_results[= ](?:false|0|no)\b/,
  fix: "`--noremote_upload_local_results`",
};
const REMOTE_CACHES: readonly RemoteCache[] = [
  BAZEL,
  {
    name: "Turborepo",
    uses: /\bTURBO_TOKEN\s*:\s*\S/,
    readOnly: /\bTURBO_REMOTE_CACHE_READ_ONLY\s*:\s*['"]?(?:true|1)\b|--cache=\S*remote:r(?!w)/,
    fix: "`TURBO_REMOTE_CACHE_READ_ONLY: true`",
  },
  {
    name: "Nx Cloud",
    uses: /\bNX_CLOUD_ACCESS_TOKEN\s*:\s*\S/,
    readOnly: /\bNX_NO_CLOUD\s*:\s*['"]?true\b/,
    fix: "a read-only access token",
  },
  {
    name: "sccache",
    uses: /\bSCCACHE_(?:BUCKET|REDIS\w*|MEMCACHED\w*|GCS_BUCKET|AZURE_CONNECTION_STRING|WEBDAV_ENDPOINT)\s*:\s*\S/,
    readOnly: /\bSCCACHE_\w*RW_MODE\s*:\s*['"]?READ_ONLY\b/,
    fix: "the backend's `SCCACHE_*_RW_MODE: READ_ONLY`",
  },
];

/** The remote caches a text can write, by its own settings and the workflow's shared `env:`. */
const writable = (text: string, caches: readonly RemoteCache[]): RemoteCache[] =>
  caches.filter((c) => c.uses.test(text) && !c.readOnly.test(text));

function row(
  file: string,
  line: number,
  what: { name: string; detail: string; suggestion: string; severity: "medium" | "low" },
): SecurityCheckResult {
  const { name, detail, suggestion, severity } = what;
  return {
    ...{ category: "supply-chain", status: "warn", severity },
    ...{ name: `${name} (${file})`, detail: `${at(file, line)}: ${detail}` },
    ...{ suggestion, rule: CACHE_RULE },
  };
}

const CACHE_MODE = /^[ \t]*cache-mode\s*:\s*['"]?(write(?:-only)?)\b/m;

function cacheModeRow(body: string, on: string, file: string): SecurityCheckResult[] {
  const m = CACHE_MODE.exec(body);
  if (!m) return [];
  return [
    row(file, lineAt(body, m.index), {
      name: `cache-mode: ${m[1]} on a trigger an outsider can start`,
      severity: "medium",
      detail:
        `the workflow runs on ${on}, which a person without write access can start, and turns on ` +
        "writes to the default branch's cache, which GitHub keeps read-only for such runs: what " +
        "this run stores, a later trusted run restores without a check",
      suggestion:
        "remove cache-mode so the run only reads the cache, and fill the cache from push runs",
    }),
  ];
}

interface Suspect {
  job: WorkflowJob;
  caches: RemoteCache[];
  why: string;
  severity: "medium" | "low";
}

function suspectRows(body: string, suspects: Suspect[], file: string): SecurityCheckResult[] {
  return suspects.flatMap(({ job, caches, why, severity }) =>
    caches.map((cache) => {
      const inJob = cache.uses.exec(job.body);
      const index = inJob ? 0 : body.search(cache.uses);
      const line = inJob
        ? job.bodyStartLine + lineAt(job.body, inJob.index) - 1
        : lineAt(body, index);
      return row(file, line, {
        name: `untrusted job can write the ${cache.name} remote cache: job ${job.id}`,
        severity,
        detail:
          `job ${job.id} ${why}, and nothing in the workflow makes its ${cache.name} remote cache ` +
          "read-only: a build output it stores is what a later trusted build may use",
        suggestion: `let this job only read the cache (${cache.fix}), and write it from push runs`,
      });
    }),
  );
}

/** Jobs on an outsider trigger that check out pull-request code or run an agent, and their caches. */
function outsiderSuspects(body: string, shared: string, on: string): Suspect[] {
  const agentSteps = parseSteps(body).filter(stepAgent);
  const agentJobs = new Set(agentSteps.map((s) => s.job));
  return parseJobs(body).flatMap((job): Suspect[] => {
    const code = bringsPullRequestCode(job);
    if (!code && !agentJobs.has(job.id)) return [];
    const runs = code ? "checks out pull-request code" : "runs an agent that reads outside text";
    const caches = writable(`${shared}\n${job.body}`, REMOTE_CACHES);
    return [{ job, caches, why: `${runs} on ${on}`, severity: "medium" }];
  });
}

/** `pull_request` jobs whose Bazel cache asks for no secret, so a fork's run can write it. */
function forkSuspects(body: string, shared: string): Suspect[] {
  const why = "runs a pull request's code, a fork's included, and its cache asks for no secret";
  return parseJobs(body)
    .filter((job) => !/\bsecrets\./.test(`${shared}\n${job.body}`))
    .map((job) => ({ job, caches: writable(job.body, [BAZEL]), why, severity: "low" }));
}

/** Jobs that run outside text or code and can write a cache trusted jobs read. */
export function auditSharedCache(content: string, file: string): SecurityCheckResult[] {
  const triggers = workflowTriggers(content);
  const on = triggers.filter((t) => OUTSIDER_TRIGGERS.includes(t)).join(", ");
  const body = stripComments(content.replace(/\r\n/g, "\n"));
  const shared = body.slice(0, Math.max(0, body.search(/^jobs\s*:/m)));
  if (on) {
    const suspects = outsiderSuspects(body, shared, on);
    return [...cacheModeRow(body, on, file), ...suspectRows(body, suspects, file)];
  }
  if (!triggers.includes("pull_request")) return [];
  return suspectRows(body, forkSuspects(body, shared), file);
}
