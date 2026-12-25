/**
 * Install-time scripts that run with a job's credentials (GitHub Actions).
 *
 * `npm ci`, `npm install` and `npm i` run lifecycle scripts: npm 10 and 11 run every one, and
 * npm 12 skips only the dependencies' scripts, never the project's own `preinstall`, `install`,
 * `postinstall` or `prepare`. The wfx-loot campaign (2026-11) added a `postinstall` to a
 * repository's own package.json; the repository's trusted workflow ran it at `npm ci`, with the
 * job's secrets in its environment.
 *
 * This rule flags such an install, in a `run:` step without `--ignore-scripts`, in a job that holds
 * a credential: the job references `${{ secrets.* }}` (env, with or run; `secrets.GITHUB_TOKEN`
 * counts), the workflow-level `env:` does, or the job can mint an OIDC token (`id-token: write` or
 * `write-all` on the job, or on the workflow when the job sets no `permissions:` of its own).
 *
 * npm only: the rest of gha-audit models no other package manager. Deterministic line scan, no
 * YAML dependency, like the rest of gha-audit.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { workflowFindingSource } from "./gha-finding-evidence.js";
import { parseJobs, type WorkflowJob } from "./gha-skip-gate.js";

const INSTALL_SCRIPTS_RULE = {
  id: "CWE-829",
  source: "cwe" as const,
  ref: "https://cwe.mitre.org/data/definitions/829.html",
  title: "Inclusion of Functionality from Untrusted Control Sphere",
};

const indentOf = (line: string): number => line.length - line.trimStart().length;
const isContent = (line: string): boolean => line.trim() !== "" && !line.trim().startsWith("#");
const stripComment = (line: string): string => line.replace(/(^|\s)#.*$/, "");
const SECRET_REF = /\$\{\{\s*secrets\.([A-Za-z0-9_]+)/g;
const NPM_INSTALL = /\bnpm\s+(ci|install|i)\b/;
const IGNORES_SCRIPTS = /--ignore-scripts(?!=false)\b/;

/** The lines of the key `key:` at `indent` (the key line and everything nested under it). */
function keyBlock(lines: string[], indent: number, key: string): string[] | null {
  const re = new RegExp(`^${key}\\s*:`);
  const at = lines.findIndex((l) => indentOf(l) === indent && re.test(l.trimStart()));
  if (at < 0) return null;
  const end = lines.findIndex((l, n) => n > at && isContent(l) && indentOf(l) <= indent);
  return lines.slice(at, end < 0 ? undefined : end);
}

/** Whether a `permissions:` block (from keyBlock) grants `id-token: write`. */
function grantsIdTokenWrite(block: string[] | null): boolean {
  if (!block) return false;
  const text = block.map(stripComment).join("\n");
  return (
    /^\s*permissions\s*:\s*[\x27\x22]?write-all\b/.test(text) ||
    /\bid-token\s*:\s*[\x27\x22]?write\b/.test(text)
  );
}

/** The `secrets.*` names a block of lines references, comments excluded. */
function secretNames(lines: string[]): string[] {
  const text = lines.filter(isContent).map(stripComment).join("\n");
  return [...new Set([...text.matchAll(SECRET_REF)].map((m) => m[1]))];
}

/** What the workflow's top level hands every job: id-token (unless overridden) and env secrets. */
export interface WorkflowCredentials {
  idToken: boolean;
  envSecrets: string[];
}

function workflowCredentials(lines: string[]): WorkflowCredentials {
  return {
    idToken: grantsIdTokenWrite(keyBlock(lines, 0, "permissions")),
    envSecrets: secretNames(keyBlock(lines, 0, "env") ?? []),
  };
}

/** The scopes a `permissions:` block (from keyBlock) grants for writing, or `write-all`. */
function writeScopes(block: string[] | null): string[] {
  const text = (block ?? []).map(stripComment).join("\n");
  if (/^\s*permissions\s*:\s*["']?write-all\b/.test(text)) return ["write-all"];
  const scopes = text.matchAll(/\b([a-z][a-z-]*)\s*:\s*["']?write\b/g);
  return [...scopes].map((m) => m[1]!).filter((scope) => scope !== "id-token");
}

/** Each job that holds a credential or can write with its token, for `kit access`. Pure. */
export function jobAccess(content: string): { job: string; held: string[] }[] {
  const lines = content.split(/\r?\n/);
  const top = workflowCredentials(lines);
  const inherited = keyBlock(lines, 0, "permissions");
  return parseJobs(content).flatMap((job) => {
    const body = job.body.split("\n");
    const own = keyBlock(body, indentOf(body.find(isContent) ?? ""), "permissions");
    const scopes = writeScopes(own ?? inherited);
    const held = jobCredentials(job, top, OWN_TOKEN);
    if (scopes.length) held.push(`token can write: ${scopes.join(", ")}`);
    return held.length ? [{ job: job.id, held }] : [];
  });
}

/** Every job has this one; what it may do is in the token's write scopes. */
const OWN_TOKEN = "GITHUB_TOKEN";

/** The credentials one job holds, in words, or [] when it holds none kit can see. */
function jobCredentials(job: WorkflowJob, top: WorkflowCredentials, leaveOut = ""): string[] {
  const body = job.body.split("\n");
  const keyIndent = indentOf(body.find(isContent) ?? "");
  const own = keyBlock(body, keyIndent, "permissions");
  const held: string[] = [];
  const named = new Set([...top.envSecrets, ...secretNames(body)]);
  const secrets = [...named].filter((name) => name !== leaveOut);
  if (secrets.length > 0) held.push(`secrets ${secrets.join(", ")}`);
  if (grantsIdTokenWrite(own)) held.push("id-token: write");
  else if (own === null && top.idToken) held.push("id-token: write (inherited from the workflow)");
  return held;
}

/** `run:` commands in a job, as [offset in body, command line]. Joins continuations within each step. */
export function runCommands(body: string[]): [number, string][] {
  const out: [number, string][] = [];
  for (let n = 0; n < body.length; n++) {
    const key = /^(\s*)(-\s+)?run\s*:\s*(.*)$/.exec(stripComment(body[n]));
    if (!key) continue;
    const keyIndent = key[1].length + (key[2]?.length ?? 0);
    const inline = key[3].trim();
    if (inline !== "" && !/^[|>][-+]?$/.test(inline)) {
      out.push([n, inline]);
      continue;
    }
    const block: [number, string][] = [];
    let m = n + 1;
    for (; m < body.length; m++) {
      if (isContent(body[m]) && indentOf(body[m]) <= keyIndent) break;
      if (isContent(body[m])) block.push([m, stripComment(body[m]).trim()]);
    }
    for (const command of joinContinuations(block)) out.push(command);
    n = m - 1;
  }
  return out;
}

function joinContinuations(cmds: [number, string][]): [number, string][] {
  const out: [number, string][] = [];
  let open = false;
  for (const [n, text] of cmds) {
    const last = out.at(-1);
    if (open && last) last[1] = `${last[1].replace(/\\$/, "")} ${text}`;
    else out.push([n, text]);
    open = text.endsWith("\\");
  }
  return out;
}

/** The npm installs in a job's run steps that do not pass --ignore-scripts. */
export function scriptedInstalls(body: string[]): [number, string][] {
  return runCommands(body).filter(([, cmd]) => NPM_INSTALL.test(cmd) && !IGNORES_SCRIPTS.test(cmd));
}

/** Flag npm installs without --ignore-scripts in jobs that hold a credential. Pure. */
export function auditInstallScripts(content: string, file: string): SecurityCheckResult[] {
  const lines = content.split(/\r?\n/);
  const top = workflowCredentials(lines);
  const out: SecurityCheckResult[] = [];
  for (const job of parseJobs(content)) {
    const held = jobCredentials(job, top);
    if (held.length === 0) continue;
    for (const [offset, cmd] of scriptedInstalls(job.body.split("\n"))) {
      out.push(finding(job.id, file, job.bodyStartLine + offset, cmd, held));
    }
  }
  return out;
}

function finding(
  job: string,
  file: string,
  line: number,
  cmd: string,
  held: string[],
): SecurityCheckResult {
  const install = NPM_INSTALL.exec(cmd)?.[0] ?? "npm install";
  return {
    category: "supply-chain",
    name: `install scripts run with credentials: job ${job} (${file}:${line})`,
    status: "warn",
    severity: "high",
    detail:
      `job "${job}" holds ${held.join("; ")} and runs \`${install}\` without --ignore-scripts: ` +
      `npm runs the project's own preinstall/install/postinstall/prepare (npm 10 and 11 also every ` +
      `dependency's), so a changed package.json runs code with those credentials (wfx-loot, 2026-11)`,
    suggestion:
      `add --ignore-scripts to \`${install}\` (run any build step the project needs as its own ` +
      `step), or move the install into a job that holds no secrets and no id-token: write`,
    rule: INSTALL_SCRIPTS_RULE,
    findingSources: [workflowFindingSource(file, "gha-install-scripts", "high", [line])],
  };
}
