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
import type { Scope } from "./install-gate-script-paths.js";
import { readScript, type ScriptRead } from "./install-gate-script-read.js";
import { SCRIPT_NAME, scriptRefs, type ScriptRef } from "./install-gate-script-refs.js";
import { plainScript } from "./install-gate-script-text.js";
import type { GateDeps, GateVerdict } from "./triage-gate.js";

const MAX_NESTING = 4;
const MAX_FILES = 64;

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
    for (const ref of scriptRefs([own, ...expansions], scope, written)) this.one(ref, text, depth);
  }

  private refuse(ref: ScriptRef, why: string): void {
    this.runs.push({ name: ref.word, refused: unreadableScript(ref.word, why) });
  }

  private one(ref: ScriptRef, command: string, depth: number): void {
    if (ref.path === null) return this.refuse(ref, "has a path kit cannot read before it runs");
    const body = ref.changed?.body ?? null;
    const read: ScriptRead =
      body !== null
        ? { kind: "text", text: body, real: ref.path }
        : readScript(onPath(ref), ref.use, /\b(?:chmod|install)\b/.test(command));
    const changed = changedFirst(ref, read.kind === "missing");
    // A program that is not a shell script is not this gate's, changed or not.
    if (read.kind === "skip" || (read.kind === "missing" && !changed)) {
      const why = read.kind === "missing" ? missingFile(ref, command) : null;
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
    const run = { name: ref.word, text: read.text, dir: scope.dir ?? undefined };
    this.runs.push(run);
    // A script that is started has variables of its own; a sourced one shares the caller's.
    const sourced = ref.use === "source";
    const zero = sourced ? scope.zero : ref.path;
    const vars = sourced ? new Map(scope.vars) : new Map<string, string[] | null>();
    this.collect(
      read.text,
      { dir: scope.dir, home: this.home, vars, self: ref.path, zero },
      depth + 1,
    );
    run.text = plainScript(read.text, vars); // the walk above filled `vars`
  }
}

/** The refusal of a script kit cannot read. */
function unreadableScript(name: string, why: string): Refusal {
  return {
    reason: `UNREAD SCRIPT: ${name} ${why}, and kit reads a script before a shell runs it (fail-closed).`,
    refusal: "script kit cannot read",
  };
}

/** Each script file `command` runs in `cwd`, in order, nested ones after the script that runs them. */
export function commandScripts(command: string, cwd: string, home = homedir()): ScriptRun[] {
  if (!command || command.length > 100_000) return [];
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

/** The line of `text` the refusal comes from: the shortest start of the text refused the same way. */
async function refusedLine<V extends Verdict>(
  run: { text: string; dir: string | undefined },
  verdict: V,
  gate: Gate<V>,
): Promise<number> {
  const lines = run.text.split("\n");
  const known = replay(verdict.checked);
  let low = 1;
  let high = lines.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    const v = await gate(lines.slice(0, middle).join("\n"), run.dir, known);
    if (v.block && v.refusal === verdict.refusal) high = middle;
    else low = middle + 1;
  }
  return low;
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
  const notes: string[] = [];
  for (const run of commandScripts(command, cwd)) {
    if ("refused" in run) return { ...verdict, ...run.refused, block: true };
    const inner = await gate(run.text, run.dir);
    if (inner.block) {
      const line = await refusedLine(run, inner, gate);
      return { ...inner, reason: `${run.name}, line ${line}: ${inner.reason}` };
    }
    notes.push(...(inner.notes ?? []).map((n) => `${run.name}: ${n}`));
  }
  return notes.length > 0 ? { ...verdict, notes: [...(verdict.notes ?? []), ...notes] } : verdict;
}
