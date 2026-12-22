/**
 * `gate-bash` reads the script files a command runs, and refuses the dangerous actions in them.
 *
 * `git push --force origin main` was refused and `bash x.sh`, with the same line in `x.sh`, passed
 * (kit-research `owasp-personal-agents-adversa-deny-wrap-vs-kit`, D2). The owner chose that kit reads
 * a script before a shell runs it (2026-12-21), refuses the dangerous actions it can name there, and
 * only warns about what it cannot read (2026-12-22; `install-gate-script-rule` holds the choice for
 * every kind of refusal).
 *
 * What is read: `bash x.sh`, `source x.sh`, `. x.sh`, `./x.sh` with a shell `#!` line or none,
 * `bash < x.sh`, `cat x.sh | bash` (`install-gate-script-refs`), and the scripts those run, to
 * `MAX_NESTING` levels. The text goes through the same decision as a command. Of a script past 64 KiB
 * the first 64 KiB are read.
 *
 * What is warned of: the rest of a longer script, a binary, a FIFO or device, no permission, a path
 * kit cannot tell, a file that does not exist yet, one that `git checkout` or `tar` may change first,
 * nesting or a file count past the bounds. One notice names the first place and counts the others.
 * Nothing is said about a missing file the text tests for first (`[ -f x ] && . x`), a missing program
 * run by its path that is not named like a script (`make && ./build/app`), or the `bin/activate` that
 * a `venv` in the same command creates.
 *
 * What is refused unread: a script the typed command itself writes first, when its new text is not in
 * the command. kit would read the old text and the shell run the new one, which is the cheapest way
 * round this gate. Text from a here-document, `echo` or `printf` is read from the command instead.
 * Inside a script file the same thing warns, like everything else kit cannot read there.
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
import { cutToSize, readScript, type ScriptRead } from "./install-gate-script-read.js";
import { SCRIPT_NAME, scriptRefs, type ScriptRef } from "./install-gate-script-refs.js";
import { readingScriptFile } from "./install-gate-script-rule.js";
import { plainScript, withoutUncalled } from "./install-gate-script-text.js";
import type { FileChange } from "./install-gate-script-writes.js";
import type { GateDeps, GateVerdict } from "./triage-gate.js";

const MAX_NESTING = 4;
const MAX_FILES = 64;
/** The longest text the gate's readers read; past it they find nothing. */
const MAX_TEXT = 100_000;
/** `cmd /c` and PowerShell bodies are read this far into a line (`install-gate-shells`). */
const LONG_WINDOWS_LINE = /^(?=.{4000})(?=.*\b(?:cmd|powershell|pwsh)\b)/im;

/** Each `cd` is resolved against the ones before it, in several readers. */
const MAX_CD = 500;

/** The part of a script the gate can read, and why it is not all of it. */
function readable(
  script: string,
  vars: ReadonlyMap<string, string[] | null>,
): { text: string; part: string | null } {
  let text = plainScript(script, vars);
  let part: string | null = null;
  if (text.length > MAX_TEXT) {
    text = plainScript(script, new Map());
    part = `is over ${MAX_TEXT} characters with its variables written in, so they were left out`;
  }
  const cds = [...text.matchAll(/\b(?:cd|pushd)\b/g)];
  if (cds.length > MAX_CD) {
    text = text.slice(0, cds[MAX_CD]!.index);
    part = `changes directory more than ${MAX_CD} times, and only its start was read`;
  }
  if (LONG_WINDOWS_LINE.test(text)) part ??= "runs cmd or PowerShell on a line too long to read";
  return { text, part };
}

/** A script a command runs: its text and where; why kit cannot read it; or why it is refused. */
export type ScriptRun =
  | { name: string; text: string; dir: string | undefined }
  | { name: string; unread: string }
  | { name: string; refused: Refusal };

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

/** What changes the file before the shell runs it, when kit does not know its new text, or null. */
function changedFirst(ref: ScriptRef, missing: boolean): FileChange | null {
  const change = ref.changed;
  if (!change || change.body !== null) return null;
  // `tar xzf t.tgz && ./tool`, `curl -o tool … && ./tool`: a program from an archive or a download,
  // which needs a triage receipt of its own (install-gate-release).
  const fetched = change.path === null || change.by === "curl" || change.by === "wget";
  if (missing && fetched && ref.use === "direct" && !SCRIPT_NAME.test(ref.path!)) return null;
  return change;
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

/** What a missing file means: null when nothing runs, else what kit says of it. */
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

  private unread(ref: ScriptRef, why: string): void {
    this.runs.push({ name: ref.word, unread: why });
  }

  private one(ref: ScriptRef, from: { text: string; chmod: boolean }, depth: number): void {
    if (ref.path === null) return this.unread(ref, "has a path kit cannot tell");
    const body = ref.changed?.body ?? null;
    const read: ScriptRead =
      body !== null
        ? { kind: "text", ...cutToSize(body), real: ref.path }
        : readScript(onPath(ref), ref.use, from.chmod);
    if (read.kind === "skip") return; // not a shell script, so not this gate's, changed or not
    const change = changedFirst(ref, read.kind === "missing");
    if (change?.path && depth === 0) return void this.runs.push(writtenFirst(ref.word, change.by));
    if (change) this.unread(ref, `is or may be changed by \`${change.by}\` before it runs`);
    if (change?.path) return; // the text on disk is not the text that runs
    if (read.kind === "text") return this.enter(ref, read, depth);
    if (read.kind === "unreadable") return this.unread(ref, read.why);
    const why = change ? null : missingFile(ref, from.text);
    if (why) this.unread(ref, why);
  }

  private enter(
    ref: ScriptRef,
    read: { text: string; real: string; cut: string | null },
    depth: number,
  ): void {
    const { scope } = ref;
    const key = `${read.real}\0${scope.dir ?? ""}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    if (depth >= MAX_NESTING)
      return this.unread(ref, `is nested more than ${MAX_NESTING} scripts deep`);
    if (this.seen.size > MAX_FILES)
      return this.unread(ref, `is past the ${MAX_FILES} scripts kit reads`);
    const run = { name: ref.word, text: "", dir: scope.dir ?? undefined };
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
    const { text, part } = readable(read.text, vars); // the walk above filled `vars`
    run.text = text;
    for (const why of [read.cut, part]) if (why) this.unread(ref, why);
  }
}

/** The refusal of a script the typed command writes before it runs it. */
const writtenFirst = (name: string, by: string): ScriptRun => ({
  name,
  refused: {
    reason:
      `${name} is written by \`${by}\` earlier in the same command, so kit cannot read the text ` +
      "the shell will run (fail-closed).",
    refusal: "script the command writes first",
  },
});

/** Each script file `command` runs in `cwd`, in order, nested ones after the script that runs them. */
export function commandScripts(command: string, cwd: string, home = homedir()): ScriptRun[] {
  if (!command) return [];
  if (command.length > MAX_TEXT) {
    const reason = `the command is over ${MAX_TEXT} characters, too long for kit to read (fail-closed)`;
    return [{ name: "the command", refused: { reason, refusal: "unreadable tool call" } }];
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
  notice?: string;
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
 * The lines of `text` where `found` holds: `line 12`, or `lines 4 to 30` when it takes more than one
 * (a download on one line, its run on another). Each half is gated on its own and the search goes on
 * in the first one where it holds, so finding the line costs at most about twice what gating the
 * script did, however long it is.
 */
async function linesWhere(
  text: string,
  found: (part: string) => Promise<boolean>,
): Promise<string> {
  const lines = text.split("\n");
  const holds = (from: number, to: number) => found(lines.slice(from, to).join("\n"));
  let from = 0;
  let to = lines.length;
  while (to - from > 1) {
    const middle = (from + to) >> 1;
    if (await holds(from, middle)) to = middle;
    else if (await holds(middle, to)) from = middle;
    else return `lines ${from + 1} to ${to}`;
  }
  return `line ${to}`;
}

/** One thing kit could not read: in which script, why, and how to find its line. */
interface Unread {
  name: string;
  why: string;
  where?: () => Promise<string>;
}

/** A script's name on one line, as short as a name should be. */
const shown = (name: string): string => {
  const line = name.replace(/\s+/g, " ").trim();
  return line.length > 80 ? `${line.slice(0, 77)}...` : line;
};

/** One notice for all of them: the first with its line, the rest as a count per script. */
async function noticeOf(unread: readonly Unread[]): Promise<string | undefined> {
  const [first, ...rest] = unread.map((u) => ({ ...u, name: shown(u.name) }));
  if (!first) return undefined;
  const at = first.where ? `${first.name}, ${await first.where()}:` : first.name;
  const names = [...new Set(rest.map((u) => u.name))].slice(0, 5).join(", ");
  const more = rest.length > 0 ? ` (and ${rest.length} more in ${names})` : "";
  return (
    `kit did not refuse this command, and could not read everything in the scripts it runs: ` +
    `${at} ${first.why.replaceAll(" (fail-closed)", "")}${more}. No dangerous action was found in ` +
    "the rest; read those places yourself."
  );
}

/**
 * Gate `command`, then each script file it runs. The first refusal wins and names the script and the
 * line; with none, the verdict on `command` stands, with the notes of its scripts and one notice of
 * what kit could not read in them. Without a `cwd` there is no directory to read a script from, so
 * only `command` is gated.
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

/**
 * Gate one script. An action that stands only in a function nothing calls does not run, as when
 * twenty scripts source one library and one of them pushes: it is warned of. A call kit cannot see
 * (a name built from a variable) is the reason it is not left out.
 */
async function gateRun<V extends Verdict>(
  run: { text: string; dir: string | undefined },
  all: readonly string[],
  gate: Gate<V>,
): Promise<{ text: string; result: V; unread: Refusal[]; uncalled?: Refusal }> {
  const { text, dir } = run;
  const full = await readingScriptFile(() => gate(text, dir));
  const { block, refusal, reason } = full.result;
  if (!block || !refusal) return { text, ...full };
  const called = withoutUncalled(text, all);
  if (called === text) return { text, ...full };
  const live = await readingScriptFile(() => gate(called, dir));
  if (live.result.block) return { text: called, ...live };
  return { text, ...live, uncalled: { refusal, reason } };
}

async function gateScripts<V extends Verdict>(
  command: string,
  cwd: string,
  verdict: V,
  gate: Gate<V>,
): Promise<V> {
  const notes = [...(verdict.notes ?? [])];
  const unread: Unread[] = [];
  const runs = commandScripts(command, cwd);
  const all = [command, ...runs.flatMap((run) => ("text" in run ? [run.text] : []))];
  for (const run of runs) {
    if ("refused" in run) return { ...verdict, ...run.refused, block: true };
    if ("unread" in run) {
      unread.push({ name: run.name, why: run.unread });
      continue;
    }
    const read = await gateRun(run, all, gate);
    const known = replay(read.result.checked);
    const again = (part: string) => readingScriptFile(() => gate(part, run.dir, known));
    const refusedAt = (refusal: RefusalClass | undefined) =>
      linesWhere(read.text, async (part) => {
        const { result } = await again(part);
        return result.block && result.refusal === refusal;
      });
    if (read.result.block) {
      const { reason, refusal } = read.result;
      return { ...read.result, reason: `${run.name}, ${await refusedAt(refusal)}: ${reason}` };
    }
    if (read.uncalled) {
      const { reason, refusal } = read.uncalled;
      const why = `a function that nothing kit read calls ${reason}`;
      unread.push({ name: run.name, why, where: () => refusedAt(refusal) });
    }
    for (const { reason, refusal } of read.unread) {
      const same = async (part: string) =>
        (await again(part)).unread.some((u) => u.refusal === refusal && u.reason === reason);
      unread.push({ name: run.name, why: reason, where: () => linesWhere(run.text, same) });
    }
    notes.push(...(read.result.notes ?? []).map((n) => `${run.name}: ${n}`));
  }
  const notice = await noticeOf(unread);
  return {
    ...verdict,
    ...(notes.length > 0 ? { notes } : {}),
    ...(notice ? { notice } : {}),
  };
}
