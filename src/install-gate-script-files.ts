/**
 * `gate-bash` reads the script files a command runs, and refuses what it would refuse typed out.
 *
 * `git push --force origin main` was refused and `bash x.sh`, with the same line in `x.sh`, passed
 * (kit-research `owasp-personal-agents-adversa-deny-wrap-vs-kit`, D2). The owner chose on
 * 2026-12-21 that kit reads a script file up to 64 KiB before a shell runs it, and refuses a
 * larger one and any it cannot read (`decision-sweep-2026-12-21`, A2).
 *
 * What is read: `bash x.sh`, `source x.sh`, `. x.sh`, `./x.sh` with a shell `#!` line or none,
 * `bash < x.sh`, `cat x.sh | bash` (`install-gate-script-refs`), and the scripts those run, to
 * `MAX_NESTING` levels. The text goes through the same decision as a command.
 *
 * What is refused unread: over the size bound, binary, a FIFO or device, no permission, a path kit
 * cannot tell, a file that does not exist yet, a file the same command writes first (a whole
 * here-document in the command is read instead), nesting or a file count past the bounds. What
 * passes: a missing file the text tests for first (`[ -f x ] && . x`), a missing program run by its
 * path that is not named like a script (`make && ./build/app`), and the `bin/activate` that a `venv`
 * in the same command creates.
 *
 * Declared limits: a script another program writes or changes while the command runs; one found
 * through PATH by a bare name; scripts in other languages; `make`, `npm run` and other runners;
 * PowerShell and `cmd` files.
 *
 * Only reads files. Runs nothing.
 */
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { HEREDOC_SHELL_CONSUMER, splitHeredocs } from "./install-gate-heredoc.js";
import type { Refusal, RefusalClass } from "./install-gate-next-step.js";
import { withRememberedStatus } from "./install-gate-rm-dirty.js";
import type { Scope } from "./install-gate-script-paths.js";
import { MAX_SCRIPT_BYTES, readScript, type ScriptRead } from "./install-gate-script-read.js";
import { SCRIPT_NAME, scriptRefs, type ScriptRef } from "./install-gate-script-refs.js";
import { plainScript } from "./install-gate-script-text.js";
import type { GateDeps, GateVerdict } from "./triage-gate.js";

const MAX_NESTING = 4;
const MAX_FILES = 64;
/** The longest text the gate's readers read; past it they find nothing, so kit refuses instead. */
const MAX_TEXT = 100_000;
/** `cmd /c` and PowerShell bodies are read this far into a line (`install-gate-shells`). */
const LONG_WINDOWS_LINE = /^(?=.{4000})(?=.*\b(?:cmd|powershell|pwsh)\b)/im;

/** Each `cd` is resolved against the ones before it, in several readers. */
const MAX_CD = 500;

/** Why the gate would read only part of `text`, or null. */
function readInPart(text: string): string | null {
  if (text.length > MAX_TEXT) return `is over ${MAX_TEXT} characters with its variables written in`;
  if ((text.match(/\b(?:cd|pushd)\b/g)?.length ?? 0) > MAX_CD)
    return `changes directory more than ${MAX_CD} times`;
  return LONG_WINDOWS_LINE.test(text) ? "runs cmd or PowerShell on a line too long to read" : null;
}

/** A script a command runs: its text and where, or why kit cannot read it. */
export type ScriptRun =
  { name: string; text: string; dir: string | undefined } | { name: string; refused: Refusal };

const HEREDOC = /<<(?!<)(-?)\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_]\w*))/g;

/**
 * `command` without the here-documents no shell reads, and the bodies of those written to a file,
 * in order. An unterminated one stays in the text.
 */
export function takeHeredocs(command: string): { text: string; written: string[] } {
  if (!command.includes("<<")) return { text: command, written: [] };
  const lines = command.split("\n");
  const kept: string[] = [];
  const written: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    kept.push(line);
    for (const m of line.matchAll(HEREDOC)) {
      const delimiterWord = m[2] ?? m[3] ?? m[4] ?? "";
      const end = lines.findIndex((l, k) => k > i && l.trim() === delimiterWord);
      if (end < 0) break;
      const body = lines.slice(i + 1, end);
      if (HEREDOC_SHELL_CONSUMER.test(line)) kept.push(...body);
      else if (/>/.test(line)) written.push(`${body.join("\n")}\n`);
      i = end;
    }
  }
  return { text: kept.join("\n"), written };
}

/** Why kit does not know what the file will hold when the shell runs it, or null. */
function changedFirst(ref: ScriptRef, missing: boolean): string | null {
  const change = ref.changed;
  if (!change || change.body !== null) return null;
  // `tar xzf t.tgz && ./tool`, `curl -o tool … && ./tool`: a program from an archive or a download,
  // which needs a triage receipt of its own (install-gate-release).
  const fetched = change.path === null || change.by === "curl" || change.by === "wget";
  if (missing && fetched && ref.use === "direct" && !SCRIPT_NAME.test(ref.path!)) return null;
  return change.path === null
    ? `may be changed by \`${change.by}\` earlier in the same command`
    : `is written by \`${change.by}\` earlier in the same command`;
}

/** The file bash finds for a bare name: `source x` looks in PATH first, `bash x` in PATH last. */
function onPath(ref: ScriptRef): string {
  const path = ref.path!;
  if (/[\\/]/.test(ref.word) || (ref.use !== "source" && ref.use !== "shell")) return path;
  if (ref.use === "shell" && existsSync(path)) return path;
  const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  return dirs.map((d) => join(d, ref.word)).find((p) => existsSync(p)) ?? path;
}

/** `python3 -m venv .venv && . .venv/bin/activate`: a file venv writes from its own template. */
const venvActivate = (ref: ScriptRef, command: string): boolean =>
  /[\\/]bin[\\/]activate$/.test(ref.path ?? "") &&
  ref.changed === null &&
  /(?:-m\s+venv|\bvirtualenv|\buv\s+venv)\b/.test(command);

/** What a missing file means: null when nothing runs, else why it is refused. */
function missingFile(ref: ScriptRef, command: string): string | null {
  if (ref.guarded || venvActivate(ref, command)) return null;
  if (ref.use === "direct" && !SCRIPT_NAME.test(ref.path!)) return null;
  return "does not exist yet";
}

class Collector {
  readonly runs: ScriptRun[] = [];
  private readonly seen = new Set<string>();

  constructor(private readonly home: string) {}

  /** The scripts `text` runs, then the ones those run. */
  collect(text: string, scope: Scope, depth: number): void {
    const { text: own, written } = takeHeredocs(text);
    const { expansions } = splitHeredocs(text);
    const refs = scriptRefs([own, ...expansions], scope, written);
    const chmod = refs.length > 0 && /\b(?:chmod|install)\b/.test(text);
    for (const ref of refs) this.one(ref, { text, chmod }, depth);
  }

  private refuse(ref: ScriptRef, why: string): void {
    this.runs.push({ name: ref.word, refused: unreadableScript(ref.word, why) });
  }

  private one(ref: ScriptRef, from: { text: string; chmod: boolean }, depth: number): void {
    if (ref.path === null) return this.refuse(ref, "has a path kit cannot read before it runs");
    const body = ref.changed?.body ?? null;
    const read: ScriptRead =
      body !== null ? writtenScript(body, ref.path) : readScript(onPath(ref), ref.use, from.chmod);
    const changed = changedFirst(ref, read.kind === "missing");
    // A program that is not a shell script is not this gate's, changed or not.
    if (read.kind === "skip" || (read.kind === "missing" && !changed)) {
      const why = read.kind === "missing" ? missingFile(ref, from.text) : null;
      if (why) this.refuse(ref, why);
      return;
    }
    if (changed) return this.refuse(ref, changed);
    if (read.kind === "unreadable") return this.refuse(ref, read.why);
    if (read.kind === "text") this.enter(ref, read, depth);
  }

  private enter(ref: ScriptRef, read: { text: string; real: string }, depth: number): void {
    const { scope } = ref;
    const key = `${read.real}\0${scope.dir ?? ""}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    if (depth >= MAX_NESTING)
      return this.refuse(ref, `is nested more than ${MAX_NESTING} scripts deep`);
    if (this.seen.size > MAX_FILES)
      return this.refuse(ref, `is past the ${MAX_FILES} scripts kit reads`);
    const at = this.runs.push({ name: ref.word, text: "", dir: scope.dir ?? undefined }) - 1;
    // A script that is started has variables of its own; a sourced one shares the caller's.
    const sourced = ref.use === "source";
    const zero = sourced ? scope.zero : ref.path;
    const vars = sourced ? new Map(scope.vars) : new Map<string, string[] | null>();
    this.collect(
      read.text,
      { dir: scope.dir, home: this.home, vars, self: ref.path, zero },
      depth + 1,
    );
    const text = plainScript(read.text, vars); // the walk above filled `vars`
    const part = readInPart(text);
    this.runs[at] = part
      ? { name: ref.word, refused: unreadableScript(ref.word, part) }
      : { name: ref.word, text, dir: scope.dir ?? undefined };
  }
}

/** A here-document the command writes to the script's path, held to the same size as a file. */
const writtenScript = (text: string, real: string): ScriptRead =>
  Buffer.byteLength(text) > MAX_SCRIPT_BYTES
    ? { kind: "unreadable", why: `is larger than ${MAX_SCRIPT_BYTES / 1024} KiB` }
    : { kind: "text", text, real };

/** The refusal of a script kit cannot read. */
function unreadableScript(name: string, why: string): Refusal {
  return {
    reason: `UNREAD SCRIPT: ${name} ${why}, and kit reads a script before a shell runs it (fail-closed).`,
    refusal: "script kit cannot read",
  };
}

/** Each script file `command` runs in `cwd`, in order, nested ones after the script that runs them. */
export function commandScripts(command: string, cwd: string, home = homedir()): ScriptRun[] {
  if (!command) return [];
  if (command.length > MAX_TEXT) {
    const why = `is over ${MAX_TEXT} characters`;
    return [{ name: "the command", refused: unreadableScript("the command", why) }];
  }
  const collector = new Collector(home);
  collector.collect(command, { dir: cwd, home, vars: new Map(), self: null, zero: null }, 0);
  return collector.runs;
}

/** What `withScripts` needs of a verdict. */
interface Verdict {
  block: boolean;
  reason: string;
  refusal?: RefusalClass;
  checked: GateVerdict[];
  notes?: string[];
}

/** Gate one text; `known` replays triage answers instead of asking again. */
type Gate<V> = (text: string, dir: string | undefined, known?: GateDeps) => Promise<V>;

/** Triage that answers from `checked`: refuses what was refused, passes the rest, records nothing. */
function replay(checked: readonly GateVerdict[]): GateDeps {
  const refused = new Set(
    checked.filter((v) => v.decision === "blocked").map((v) => v.triageTarget),
  );
  return {
    runTriage: async (type, target) => ({ type, target, passed: !refused.has(target), output: "" }),
    recordPass: async () => {},
    recordBins: async () => {},
  };
}

/**
 * The lines of a script the refusal comes from: `line 12`, or `lines 4 to 30` when it takes more than
 * one (a download on one line, its run on another). Each half is gated on its own and the search goes
 * on in the first one that is refused the same way, so finding the line costs at most about twice
 * what gating the script did, however long it is.
 */
async function refusedLines<V extends Verdict>(
  run: { text: string; dir: string | undefined },
  verdict: V,
  gate: Gate<V>,
): Promise<string> {
  const lines = run.text.split("\n");
  const known = replay(verdict.checked);
  const refused = async (from: number, to: number) => {
    const v = await gate(lines.slice(from, to).join("\n"), run.dir, known);
    return v.block && v.refusal === verdict.refusal;
  };
  let from = 0;
  let to = lines.length;
  while (to - from > 1) {
    const middle = (from + to) >> 1;
    if (await refused(from, middle)) to = middle;
    else if (await refused(middle, to)) from = middle;
    else return `lines ${from + 1} to ${to}`;
  }
  return `line ${to}`;
}

/**
 * Gate `command`, then each script file it runs. The first refusal wins and names the script and
 * the line; with none, the verdict on `command` stands, with the notes of its scripts. Without a
 * `cwd` there is no directory to read a script from, so only `command` is gated.
 */
export async function withScripts<V extends Verdict>(
  command: string,
  cwd: string | undefined,
  gate: Gate<V>,
): Promise<V> {
  const verdict = await gate(command, cwd);
  if (verdict.block || !cwd) return verdict;
  return withRememberedStatus(() => gateScripts(command, cwd, verdict, gate));
}

async function gateScripts<V extends Verdict>(
  command: string,
  cwd: string,
  verdict: V,
  gate: Gate<V>,
): Promise<V> {
  const notes: string[] = [];
  for (const run of commandScripts(command, cwd)) {
    if ("refused" in run) return { ...verdict, ...run.refused, block: true };
    const inner = await gate(run.text, run.dir);
    if (inner.block) {
      const where = await refusedLines(run, inner, gate);
      return { ...inner, reason: `${run.name}, ${where}: ${inner.reason}` };
    }
    notes.push(...(inner.notes ?? []).map((n) => `${run.name}: ${n}`));
  }
  return notes.length > 0 ? { ...verdict, notes: [...(verdict.notes ?? []), ...notes] } : verdict;
}
