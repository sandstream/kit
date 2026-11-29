import { runCommands } from "./gha-install-scripts.js";
import { parseJobs, type WorkflowJob } from "./gha-skip-gate.js";
import { parseCiNpmCommand, type LiteralNpmInstall } from "./ci-npm-install-profile.js";

interface WorkflowSource {
  readonly file: string;
  readonly text: string;
}

interface WorkflowPosition {
  readonly file: string;
  readonly line: number;
}

interface CiNpmInstall extends LiteralNpmInstall, WorkflowPosition {
  /** Literal path relative to the declared Actions workspace. */
  readonly cwd: string;
}

type CiInstallGapCode =
  | "conflicting-install-profiles"
  | "reusable-workflow"
  | "unsupported-action"
  | "unsupported-command"
  | "unsupported-environment"
  | "unsupported-shell"
  | "unsupported-working-directory"
  | "unsupported-workflow";

interface CiInstallGap {
  readonly code: CiInstallGapCode;
  readonly source?: WorkflowPosition;
}

export interface CiNpmInstallObservation {
  readonly status: "complete" | "unobserved" | "incomplete";
  readonly installs: readonly CiNpmInstall[];
  readonly gaps: readonly CiInstallGap[];
}

interface Field {
  readonly value: string;
  readonly lines: string[];
  readonly line: number;
}

type Fields = ReadonlyMap<string, Field>;

interface Collector {
  readonly installs: CiNpmInstall[];
  readonly gaps: CiInstallGap[];
}

const plainKey = /^( *)([A-Za-z_][A-Za-z0-9_-]*):(?: |$)(.*)$/;
const indent = (line: string): number => line.length - line.trimStart().length;
const isContent = (line: string): boolean => !/^(?: *#| *$)/.test(line);

/** Read only a plain block mapping at this level. Defer nested syntax to the field's consumer. */
function fields(lines: string[], first: number, level?: number): Fields | null {
  const keys = new Map<string, Field>();
  let active: Field | undefined;
  const mappingIndent = level ?? indent(lines.find(isContent) ?? "");
  for (const [offset, text] of lines.entries()) {
    if (!isContent(text)) {
      active?.lines.push(text);
      continue;
    }
    if (indent(text) > mappingIndent) {
      if (!active) return null;
      active.lines.push(text);
      continue;
    }
    const match = plainKey.exec(text);
    if (!match || indent(text) !== mappingIndent || keys.has(match[2])) return null;
    active = { value: match[3].trim(), lines: [], line: first + offset };
    keys.set(match[2], active);
  }
  return keys;
}

function scalar(text: string): string | null {
  const v = text.trim();
  if (v.startsWith("'") || v.startsWith('"')) {
    return /^(?:'[^']*'|"[^"\\]*")(?: +#.*)?$/.test(v) ? v.slice(1, v.lastIndexOf(v[0])) : null;
  }
  return v.replace(/(?:^| +)#.*$/, "").trimEnd();
}

function nested(field: Field): Fields | null {
  return scalar(field.value) === "" ? fields(field.lines, field.line + 1) : null;
}

function fieldScalar(field?: Field): string | null {
  return !field || field.lines.some(isContent) ? null : scalar(field.value);
}

function defaults(map: Fields): Fields | null {
  const value = map.get("defaults");
  if (!value) return new Map();
  const block = nested(value);
  const run = block?.get("run");
  return run && block?.size === 1 ? nested(run) : null;
}

function stepFields(steps: Field): Fields[] | null {
  if (scalar(steps.value) !== "") return null;
  const level = indent(steps.lines.find(isContent) ?? "");
  const starts: number[] = [];
  for (const [i, text] of steps.lines.entries()) {
    if (!isContent(text) || indent(text) > level) continue;
    if (indent(text) !== level || !/^ *- +\S/.test(text)) return null;
    starts.push(i);
  }
  const mapped = starts.map((start, i) => {
    const lines = steps.lines.slice(start, starts[i + 1]);
    const head = /^( *)-( +)/.exec(lines[0]);
    if (!head) return null;
    lines[0] = " ".repeat(head[0].length) + lines[0].slice(head[0].length);
    return fields(lines, steps.line + start + 1);
  });
  return mapped.every((map) => map !== null) ? mapped : null;
}

function literalCwd(field?: Field): string | null {
  if (!field) return ".";
  const value = fieldScalar(field);
  if (value === null || unquotedYamlValue(field.value, value)) return null;
  const cwd = value.replace(/^\.\//, "").replace(/\/$/, "");
  if (cwd === "." || value === "./") return ".";
  if (
    !cwd ||
    !cwd.split("/").every((part) => /^[A-Za-z0-9_.-]+$/.test(part) && part !== "." && part !== "..")
  )
    return null;
  return cwd;
}

function unquotedYamlValue(raw: string, value: string): boolean {
  return (
    !/^['"]/.test(raw) && /^(?:-|null|true|false|\.inf|\.nan|[-+]?[0-9][0-9_.-]*)$/i.test(value)
  );
}

function supportedShell(shell?: Field, runner?: Field): boolean {
  if (shell) return /^(bash|sh)$/.test(fieldScalar(shell) ?? "");
  return /^(?:ubuntu|macos)-(?:latest|[0-9]+(?:\.[0-9]+)?(?:-arm64)?)$/.test(
    fieldScalar(runner) ?? "",
  );
}

function knownSetupStep(step: Fields, uses: Field): boolean {
  const action = fieldScalar(uses) ?? "";
  if (/^actions\/checkout@[A-Za-z0-9_.-]+$/.test(action)) {
    const withField = step.get("with");
    if (!withField) return true;
    const withMap = nested(withField);
    return (
      withMap !== null &&
      [...withMap.keys()].every((key) => key === "fetch-depth" || key === "persist-credentials")
    );
  }
  return /^actions\/setup-node@[A-Za-z0-9_.-]+$/.test(action);
}

function sourceCommands(run: Field): [number, string][] | null {
  const text = scalar(run.value);
  if (text === null || text === "" || (/^[>|]/.test(text) && !/^\|[-+]?$/.test(text))) return null;
  if (!text.startsWith("|")) {
    return run.lines.some(isContent) ? null : [[run.line, text]];
  }
  const blockIndent = indent(run.lines.find(isContent) ?? "");
  if (
    blockIndent === 0 ||
    run.lines.some((line) => isContent(line) && (indent(line) < blockIndent || /[\\#]/.test(line)))
  )
    return null;
  const headerIndent = blockIndent - 1;
  return runCommands([" ".repeat(headerIndent) + "run: |", ...run.lines]).map(
    ([offset, value]): [number, string] => [run.line + offset, value],
  );
}

function gap(collector: Collector, code: CiInstallGapCode, file?: string, line = 1): void {
  collector.gaps.push(file ? { code, source: { file, line } } : { code });
}

interface JobContext {
  readonly workflow: Fields;
  readonly job: Fields;
  readonly inherited: Fields;
  readonly file: string;
}

function collectCommands(collector: Collector, run: Field, file: string, cwd: string): void {
  const commands = sourceCommands(run);
  if (!commands?.length) return gap(collector, "unsupported-command", file, run.line);
  for (const [line, command] of commands) {
    const installs = parseCiNpmCommand(command);
    if (!installs) return gap(collector, "unsupported-command", file, line);
    collector.installs.push(...installs.map((install) => ({ ...install, file, line, cwd })));
  }
}

function collectStep(collector: Collector, step: Fields, context: JobContext): void {
  const run = step.get("run");
  const uses = step.get("uses");
  if (run) return collectRunStep(collector, step, context, run, uses);
  if (!uses || !knownSetupStep(step, uses))
    gap(collector, "unsupported-action", context.file, uses?.line ?? [...step.values()][0]?.line);
}

function collectRunStep(
  collector: Collector,
  step: Fields,
  context: JobContext,
  run: Field,
  uses?: Field,
): void {
  const { job, workflow, inherited, file } = context;
  const fail = (code: CiInstallGapCode, line = run.line) => gap(collector, code, file, line);
  if (uses || !supportedShell(step.get("shell") ?? inherited.get("shell"), job.get("runs-on")))
    return fail("unsupported-shell", uses?.line ?? run.line);
  const env = step.get("env") ?? job.get("env") ?? workflow.get("env");
  if (env) return fail("unsupported-environment", env.line);
  const directory = step.get("working-directory") ?? inherited.get("working-directory");
  const cwd = literalCwd(directory);
  if (cwd === null) return fail("unsupported-working-directory", directory?.line);
  collectCommands(collector, run, file, cwd);
}

function collectJob(
  collector: Collector,
  file: string,
  workflow: Fields,
  base: Fields,
  parsed: WorkflowJob,
) {
  const job = fields(parsed.body.split("\n"), parsed.bodyStartLine);
  const source = parsed.bodyStartLine - 1;
  if (!job) return gap(collector, "unsupported-workflow", file, source);
  const uses = job.get("uses");
  if (uses) return gap(collector, "reusable-workflow", file, uses.line);
  const own = defaults(job);
  const stepsField = job.get("steps");
  const steps = stepsField && stepFields(stepsField);
  if (!own || !steps?.length) return gap(collector, "unsupported-workflow", file, source);
  const inherited = new Map([...base, ...own]);
  for (const step of steps) collectStep(collector, step, { workflow, job, inherited, file });
}

function collectWorkflow(collector: Collector, file: string, text: string) {
  if (
    text.length > 256 * 1024 ||
    /^(?: *\t| *---\s*$)|[\x00-\x08\x0b\x0c\x0e-\x1f]|\r(?!\n)/m.test(text)
  )
    return gap(collector, "unsupported-workflow", file);
  const workflow = fields(text.split(/\r?\n/), 1, 0);
  const base = workflow && defaults(workflow);
  const jobBlock = workflow?.get("jobs");
  const jobFields = jobBlock && nested(jobBlock);
  const parsed = parseJobs(text);
  if (!workflow || !base || !jobFields || parsed.length === 0 || parsed.length !== jobFields.size)
    return gap(collector, "unsupported-workflow", file, jobBlock?.line);
  if (parsed.some((job) => jobFields.get(job.id)?.line !== job.bodyStartLine - 1))
    return gap(collector, "unsupported-workflow", file, jobBlock?.line);
  for (const job of parsed) collectJob(collector, file, workflow, base, job);
}

function compareProfiles(collector: Collector): void {
  const firstByDirectory = new Map<string, string>();
  for (const install of collector.installs) {
    const signature = JSON.stringify(install.flags);
    const previous = firstByDirectory.get(install.cwd);
    if (previous === undefined) firstByDirectory.set(install.cwd, signature);
    else if (previous !== signature)
      gap(collector, "conflicting-install-profiles", install.file, install.line);
  }
}

/**
 * Observe a bounded subset of npm install declarations from immutable workflow text. The caller
 * owns snapshot identity and npm configuration. Literal rows provide no evidence of a job run.
 */
export function observeCiNpmInstalls(
  workflows: readonly WorkflowSource[],
): CiNpmInstallObservation {
  const collector: Collector = { installs: [], gaps: [] };
  if (workflows.length > 64) gap(collector, "unsupported-workflow");
  const seen = new Set<string>();
  for (const { file, text } of workflows.slice(0, 64)) {
    if (
      !/^\.github\/workflows\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}\.ya?ml$/.test(file) ||
      seen.has(file)
    ) {
      gap(collector, "unsupported-workflow");
      continue;
    }
    seen.add(file);
    collectWorkflow(collector, file, text);
  }
  compareProfiles(collector);
  const status = collector.gaps.length
    ? "incomplete"
    : collector.installs.length
      ? "complete"
      : "unobserved";
  return { status, ...collector };
}
