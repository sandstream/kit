/**
 * A self-hosted runner that runs a pull request's code (owner decision 2026-12-25; kit-research
 * `linkedin-batch-2026-12-25-vs-kit`).
 *
 * GitHub: self-hosted runners "should almost never be used for public repositories", because anyone
 * who can open a pull request can run code on the machine; on a private repository, that is anyone who
 * can fork it (docs.github.com, "Secure use reference", read 2026-12-25). A hosted runner is thrown away
 * after the job. A self-hosted one keeps its files, its network and what the last job left behind.
 *
 * Reported: a job whose `runs-on` names `self-hosted`, on `pull_request`, or on a trigger an outsider
 * can start when the job brings pull-request code in. A job-level `if:` that keeps forks out
 * (`github.event.pull_request.head.repo.full_name == github.repository`, or `….fork == false`) clears
 * it. kit cannot see from the file whether the repository is public, whether the runner is ephemeral, or
 * whether GitHub asks for approval first, so the row says so.
 *
 * Not seen: a runner chosen by an expression (`${{ matrix.os }}`), by a group or by another label only.
 * Line scan, no YAML dependency (ADR-0002). Pure.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { OUTSIDER_TRIGGERS } from "./gha-agent-steps.js";
import { at, jobLine } from "./gha-lines.js";
import { bringsPullRequestCode, stripComments, workflowTriggers } from "./gha-pwn.js";
import { parseJobs, type WorkflowJob } from "./gha-skip-gate.js";

const RUNNER_RULE = {
  id: "CICD-SEC-7",
  source: "owasp" as const,
  ref: "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-07-Insecure-System-Configuration",
  title: "Insecure System Configuration",
};

/** `runs-on: self-hosted`, `[self-hosted, x64]`, a block list, or `labels:` under it. */
const SELF_HOSTED =
  /^[ \t]*runs-on[ \t]*:(?:[^\n]*|[ \t]*\n(?:[ \t]+(?:-|labels[ \t]*:)[^\n]*\n)*?[^\n]*)\bself-hosted\b/m;

const FORKS_OUT =
  /head\.repo\.full_name\s*==\s*github\.repository\b|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name|head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork\b/;

/** An `if:` that lets a fork's run through on one side of an `||` does not keep forks out. */
const keepsForksOut = (job: WorkflowJob): boolean =>
  job.cond.split("||").every((branch) => FORKS_OUT.test(branch));

/** Jobs on a self-hosted runner that run a pull request's code. */
export function auditSelfHosted(content: string, file: string): SecurityCheckResult[] {
  const triggers = workflowTriggers(content);
  const fromPull = triggers.includes("pull_request");
  if (!fromPull && !triggers.some((t) => OUTSIDER_TRIGGERS.includes(t))) return [];
  const body = stripComments(content.replace(/\r\n/g, "\n"));
  const jobs = parseJobs(body);
  return jobs
    .filter((job) => SELF_HOSTED.test(`${job.body}\n`) && !keepsForksOut(job))
    .filter((job) => fromPull || bringsPullRequestCode(job))
    .map((job) => ({
      category: "supply-chain" as const,
      name: `self-hosted runner runs pull-request code: job ${job.id} (${file})`,
      status: "warn" as const,
      severity: "medium" as const,
      detail:
        `${at(file, jobLine(body.split("\n"), jobs, job.id, /^runs-on\s*:/))}: job ${job.id} runs a ` +
        "pull request's code on a self-hosted runner. In a public repository anyone can open one; in a " +
        "private one, anyone who can fork it. The code runs on your machine and can stay there after " +
        "the job. kit cannot see whether the repository is public or the runner is thrown away",
      suggestion:
        "run pull requests on a hosted runner and keep the self-hosted one for push and release jobs, " +
        "or keep forks out with `if: github.event.pull_request.head.repo.full_name == github.repository`",
      rule: RUNNER_RULE,
    }));
}
