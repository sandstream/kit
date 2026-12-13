// `kit triage prompt "<text>"`: read a pasted install prompt before an agent follows it.
// The text is data: nothing it names is fetched, cloned or run.
import { c } from "./utils/colors.js";
import {
  INSTRUCTION_SCAN_FLOOR,
  sanitizeInstructionDisplay,
  scanInstructionText,
  type InstructionFinding,
} from "./instruction-scan-text.js";
import { repoSourceArg } from "./install-gate-repos.js";
import { promptAsksOf, renderPromptAsk, type PromptAsk } from "./triage-prompt-asks.js";
import { hasFlag } from "./utils/flags.js";

export const UNVERSIONED =
  "the target is unversioned: what runs is whatever it serves when fetched";

export interface PromptUrl {
  url: string;
  host: string;
}

export interface PromptClone {
  url: string;
  /** `owner/repo` when the clone is from github.com, which `kit triage repo` reads. */
  ownerRepo: string | null;
}

/** A repository an agent installer adds: a plugin marketplace or a skills repo. */
export interface PromptRepoInstall {
  /** The installer as written, e.g. `codex plugin marketplace add`. */
  installer: string;
  source: string;
  /** `owner/repo` when the source is on GitHub, which `kit triage repo` reads. */
  ownerRepo: string | null;
}

export interface PromptTriage {
  findings: InstructionFinding[];
  urls: PromptUrl[];
  clones: PromptClone[];
  repoInstalls: PromptRepoInstall[];
  /** What the text asks the agent to do (installs, hooks, user-level file writes): facts, not scored. */
  asks: PromptAsk[];
  nextSteps: string[];
}

const URL_RE = /\bhttps?:\/\/[^\s<>"'`]+/gi;
/** `git clone`, its options, then the first token shaped like a remote (URL or scp-style). */
const CLONE_RE = /\bgit\s+clone\b[^\n]*?\s((?:https?|ssh|git):\/\/\S+|[\w.-]+@[\w.-]+:\S+)/gi;
const GITHUB_RE =
  /^(?:https?:\/\/(?:www\.)?github\.com\/|git@github\.com:)([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i;

/** A URL as written, without the sentence punctuation or closing bracket that follows it. */
function trimUrl(raw: string): string {
  let url = raw.replace(/["'`]+$/, "").replace(/[.,;:!?]+$/, "");
  while (/[)\]]$/.test(url)) {
    const open = url.endsWith(")") ? "(" : "[";
    const close = url.slice(-1);
    if (url.split(open).length >= url.split(close).length) break;
    url = url.slice(0, -1).replace(/[.,;:!?]+$/, "");
  }
  return url;
}

function urlsOf(text: string): PromptUrl[] {
  const seen = new Map<string, PromptUrl>();
  for (const m of text.matchAll(URL_RE)) {
    const url = trimUrl(m[0]);
    let host: string;
    try {
      host = new URL(url).hostname;
    } catch {
      continue;
    }
    if (!seen.has(url)) seen.set(url, { url, host });
  }
  return [...seen.values()];
}

function clonesOf(text: string): PromptClone[] {
  const clones: PromptClone[] = [];
  for (const m of text.matchAll(CLONE_RE)) {
    const url = trimUrl(m[1]);
    const gh = GITHUB_RE.exec(url);
    clones.push({ url, ownerRepo: gh ? `${gh[1]}/${gh[2]}` : null });
  }
  return clones;
}

/**
 * `claude|codex plugin marketplace add <source>` and `npx skills add <source>`: installers whose
 * payload is a repository, not a package (kit-research copybook-vs-kit). The installer, then the
 * rest of its line or inline-code span.
 */
const REPO_INSTALL_RE =
  /\b((?:claude|codex)\s+plugins?\s+marketplace\s+add|(?:npx|bunx|pnpx|pnpm\s+dlx)\s+(?:(?:-y|--yes)\s+)?skills(?:@[\w.-]+)?\s+add)\b([^\n`]*)/gi;
/** Codex's `--ref <ref>` / `--sparse <path>` and the skills CLI's `--skill` / `-a` take a value. */
const VALUE_FLAGS = new Set(["--ref", "--sparse", "--skill", "-s", "--agent", "-a"]);

/** The first positional after the installer, unquoted and without trailing punctuation. */
function sourceArg(rest: string): string | undefined {
  const words = rest.trim().split(/\s+/).filter(Boolean);
  for (let i = 0; i < words.length; i++) {
    if (VALUE_FLAGS.has(words[i])) i++;
    else if (!words[i].startsWith("-")) return trimUrl(words[i].replace(/^["']+|["']+$/g, ""));
  }
  return undefined;
}

/**
 * Read with the gate's own source parser, so a source the gate refuses is not called GitHub. One
 * entry per installer and source, as `urlsOf` keeps one per URL: a prompt that lists the skills, then
 * installs them for one agent and for every agent, names the same source three times
 * (kit-research `archify-vs-kit`).
 */
function repoInstallsOf(text: string): PromptRepoInstall[] {
  const installs = new Map<string, PromptRepoInstall>();
  for (const m of text.matchAll(REPO_INSTALL_RE)) {
    const source = sourceArg(m[2]);
    const parsed = source ? repoSourceArg(source) : null;
    if (!source || !parsed) continue; // no source, or a local path: nothing to triage
    const ownerRepo = "ref" in parsed ? parsed.ref.replace(/^github:/, "") : null;
    const installer = m[1].replace(/\s+/g, " ");
    const key = `${installer}\n${ownerRepo ?? source}`;
    if (!installs.has(key)) installs.set(key, { installer, source, ownerRepo });
  }
  return [...installs.values()];
}

function repoInstallSteps(installs: PromptRepoInstall[]): string[] {
  return installs.map((r) =>
    r.ownerRepo
      ? `before \`${r.installer}\`: \`kit triage repo ${r.ownerRepo}\``
      : `${r.source}: not a GitHub repository, so \`kit triage repo\` cannot score it`,
  );
}

function nextStepsFor(urls: PromptUrl[], clones: PromptClone[], repos: string[]): string[] {
  const steps: string[] = [];
  // A repository URL is the repo itself, not an instruction file to fetch.
  const cloned = new Set([...clones.map((clone) => clone.url), ...repos]);
  if (urls.some((u) => !cloned.has(u.url)))
    steps.push(
      "for a fetched instruction file: save it without running it, then `kit triage instructions <fetched file>`",
    );
  for (const clone of clones) {
    if (clone.ownerRepo) steps.push(`before cloning: \`kit triage repo ${clone.ownerRepo}\``);
    else
      steps.push(`${clone.url}: not a GitHub repository, so \`kit triage repo\` cannot score it`);
  }
  if (clones.length)
    steps.push(
      "after cloning, before an agent loads it: `kit triage skill <cloned dir>` and `kit triage instructions <cloned dir>`",
    );
  return steps;
}

/** A `curl | sh` the findings already name on its line (`pipe-to-shell`) is not listed again. */
function asksNotInFindings(asks: PromptAsk[], findings: InstructionFinding[]): PromptAsk[] {
  const piped = new Set(
    findings
      .filter((f) => f.rule === "injection:pipe-to-shell" || f.rule === "exec-after-download")
      .map((f) => f.line),
  );
  return asks.filter((a) => !(a.via === "curl | sh" && piped.has(a.line)));
}

/** Triage a pasted prompt. Pure: no fetch, no clone, no execution. */
export function triagePrompt(text: string): PromptTriage {
  const urls = urlsOf(text);
  const clones = clonesOf(text);
  const repoInstalls = repoInstallsOf(text);
  const findings = scanInstructionText("prompt", text);
  return {
    findings,
    urls,
    clones,
    repoInstalls,
    asks: asksNotInFindings(promptAsksOf(text), findings),
    nextSteps: [
      ...nextStepsFor(
        urls,
        clones,
        repoInstalls.map((r) => r.source),
      ),
      ...repoInstallSteps(repoInstalls),
    ],
  };
}

/** Findings that fail the triage: all but a heuristic rule's, which is a warning to read. */
function promptFailures(t: PromptTriage): number {
  return t.findings.filter((f) => !f.heuristic).length;
}

/** A finding's line: a heuristic rule's is a warning (`!`), every other one a failure. */
function promptFindingLine(f: InstructionFinding): string {
  return f.heuristic
    ? `  ${c.yellow}!${c.reset} line ${f.line} [${f.rule}, heuristic] ${f.excerpt}`
    : `  ${c.red}✗${c.reset} line ${f.line} [${f.rule}] ${f.excerpt}`;
}

function promptVerdict(t: PromptTriage): string {
  const failing = promptFailures(t);
  const warnings = t.findings.length - failing;
  const warned = warnings ? `, ${warnings} heuristic warning(s)` : "";
  if (failing) return `${c.red}${failing} finding(s)${c.reset}${warned}`;
  return `${warnings ? c.yellow : c.green}no finding${warned}${c.reset}`;
}

/** The report lines, uncoloured except for the marks. Every echoed piece of the text is sanitized. */
export function renderPromptTriage(t: PromptTriage): string[] {
  const out = [`${c.bold}kit triage prompt${c.reset}`];
  for (const f of t.findings) out.push(promptFindingLine(f));
  for (const u of t.urls)
    out.push(
      `  ${c.yellow}!${c.reset} url ${sanitizeInstructionDisplay(u.url)} (host ${sanitizeInstructionDisplay(u.host)})`,
    );
  if (t.urls.length) out.push(`  ${c.yellow}!${c.reset} ${UNVERSIONED}`);
  for (const r of t.repoInstalls)
    out.push(
      `  ${c.yellow}!${c.reset} repo ${sanitizeInstructionDisplay(r.ownerRepo ?? r.source)} (${r.installer})`,
    );
  if (t.asks.length) {
    out.push(`  ${c.dim}asks the agent to (facts, not scored):${c.reset}`);
    for (const a of t.asks) out.push(`    ${c.dim}·${c.reset} ${renderPromptAsk(a)}`);
  }
  out.push(`\n  prompt read, nothing fetched or run: ${promptVerdict(t)}.`);
  if (t.nextSteps.length) {
    out.push("  Next:");
    for (const step of t.nextSteps) out.push(`    ${sanitizeInstructionDisplay(step)}`);
  }
  out.push(`  ${c.dim}${INSTRUCTION_SCAN_FLOOR}${c.reset}`);
  return out;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk as Buffer));
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Succeed only when the text has no finding but a heuristic warning, as `kit triage instructions` does. The asks never
 * change the result. `--json` prints the same triage as one object.
 */
export async function cmdTriagePrompt(args: string[]): Promise<boolean> {
  const words = args.filter((a) => a === "-" || !a.startsWith("--"));
  const fromStdin = words.length === 0 || (words.length === 1 && words[0] === "-");
  if (fromStdin && process.stdin.isTTY) {
    console.error(
      'kit triage prompt: give the text as an argument, or pipe it on stdin: kit triage prompt "<text>"',
    );
    return false;
  }
  const text = fromStdin ? await readStdin() : words.join(" ");
  const triage = triagePrompt(text);
  if (hasFlag(args, "--json"))
    console.log(JSON.stringify({ ok: promptFailures(triage) === 0, ...triage }, null, 2));
  else for (const line of renderPromptTriage(triage)) console.log(line);
  return promptFailures(triage) === 0;
}
