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
import { delimiter, isAbsolute, join, relative } from "node:path";
import { HEREDOC_SHELL_CONSUMER, splitHeredocs } from "./install-gate-heredoc.js";
import {
  UNREADABLE_NESTING,
  UnreadableNesting,
  withinNestedBudget,
} from "./install-gate-nested-budget.js";
import type { Refusal, RefusalClass } from "./install-gate-next-step.js";
import { withRememberedStatus } from "./install-gate-rm-dirty.js";
import type { Scope } from "./install-gate-script-paths.js";
import { cutToSize, readScript, type ScriptRead } from "./install-gate-script-read.js";
import {
  lastWrite,
  SCRIPT_NAME,
  scriptRefs,
  type ScriptRef,
  type Written,
} from "./install-gate-script-refs.js";
import { asScriptFile, readingScriptFile } from "./install-gate-script-rule.js";
import { copiesOf } from "./install-gate-launchers.js";
import { withWholeValues } from "./install-gate-shell-vars.js";
import { markOwnTemp } from "./install-gate-script-temp.js";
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
function changedFirst(ref: ScriptRef, depth: number, read: ScriptRead["kind"]): FileChange | null {
  const change = ref.changed;
  if (!change || change.body !== null) return null;
  // `echo … >> x`: kit has read the file and what is added. Typed, that stays a refusal.
  if (depth > 0 && change.added !== undefined && read === "text") return null;
  // `tar xzf t.tgz && ./tool`, `curl -o tool … && ./tool`: a program from an archive or a download,
  // which needs a triage receipt of its own (install-gate-release).
  const fetched = change.path === null || change.by === "curl" || change.by === "wget";
  if (read === "missing" && fetched && ref.use === "direct" && !SCRIPT_NAME.test(ref.path!))
    return null;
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

/** The text the command itself writes to the script, or the file as it is, with what it adds. */
function textOf(ref: ScriptRef, path: string, chmod: boolean): ScriptRead {
  const { body = null, added } = ref.changed ?? {};
  if (body !== null) return { kind: "text", ...cutToSize(body), real: path };
  const read = readScript(onPath(ref), ref.use, chmod);
  if (added === undefined) return read;
  if (read.kind === "missing") return { kind: "text", ...cutToSize(added), real: path };
  return read.kind === "text" ? { ...read, text: read.text + added } : read;
}

/** `python3 -m venv .venv && . .venv/bin/activate`: a file venv writes from its own template. */
const venvActivate = (ref: ScriptRef, command: string): boolean =>
  /[\\/]bin[\\/]activate$/.test(ref.path ?? "") &&
  ref.changed === null &&
  /(?:-m\s+venv|\bvirtualenv|\buv\s+venv)\b/.test(command);

/** The text that runs a script, how deep it stands, and the directory of the typed command. */
interface From {
  text: string;
  chmod: boolean;
  depth: number;
  cwd: string;
}

/** What a missing file means: null when nothing runs, else what kit says of it. */
function missingFile(ref: ScriptRef, from: From): string | null {
  if (ref.guarded || venvActivate(ref, from.text)) return null;
  if (ref.use === "direct" && !SCRIPT_NAME.test(ref.path!)) return null;
  // The shell finds no file and runs nothing: `source /opt/tool/activate` first in a script. A path
  // in the project is not judged so, because another tool call may be writing it at this moment.
  const project = relative(from.cwd, ref.path!);
  const outside = project.startsWith("..") || isAbsolute(project);
  if (ref.first && outside && from.depth > 0) return null;
  return "does not exist yet";
}

/** The run of a script that is started, not sourced. */
type Started = Extract<ScriptRun, { text: string }>;

/** A script entered: what was written before it ran, and each script it led to. */
interface Entry {
  written: Written | null;
  paths: string[];
}

/** What the command did to the file: gave it a text, added one, or something kit cannot read. */
function effect(change: FileChange | null): string {
  if (!change?.path) return "";
  if (change.body !== null) return `=${change.body}`;
  return change.added === undefined ? "?" : `+${change.added}`;
}

/** Would reading the script again find the same text behind each script it leads to? */
const sameTexts = (entry: Entry, written: Written | null): boolean =>
  entry.written === written ||
  entry.paths.every((p) => effect(lastWrite(entry.written, p)) === effect(lastWrite(written, p)));

/** What ran before a script: whether it can have made a file, and what it wrote. */
type Led = Pick<ScriptRef, "first" | "written">;

class Collector {
  readonly runs: ScriptRun[] = [];
  /** The scripts entered, by path and directory. */
  private readonly entered = new Map<string, Entry[]>();
  private count = 0;
  /** The path of each script reference, in order. */
  private readonly paths: string[] = [];
  /** The scripts started, not sourced, and the sourced ones (null when kit cannot read one). */
  private readonly started: { run: Started; script: string; vars: Scope["vars"] }[] = [];
  private readonly sourced = new Map<string, string[] | null>();

  constructor(
    private readonly home: string,
    private readonly cwd: string,
  ) {}

  /** The scripts `text` runs, then the ones those run; `led` is what the text that ran it left. */
  collect(text: string, scope: Scope, depth: number, led: Led = { first: true, written: null }) {
    const { text: own, written } = takeHeredocs(text);
    const { expansions, copies } = this.expansions(text, own, depth);
    const given = { heredocs: written, copies, first: led.first, before: led.written };
    const refs = scriptRefs([own, ...expansions], scope, given);
    const chmod = refs.length > 0 && /\b(?:chmod|install)\b/.test(text);
    for (const ref of refs) this.one(ref, { text, chmod, depth, cwd: this.cwd });
  }

  /**
   * What a shell also runs in `text`, and `own` (`text` without its here-documents) with its
   * variables written in. A typed command nested past what kit reads is refused.
   */
  private expansions(text: string, own: string, depth: number) {
    const read = () => {
      const { command, expansions } = splitHeredocs(text);
      const whole = new Set(copiesOf(command));
      return { expansions: expansions.filter((e) => !whole.has(e)), copies: copiesOf(own) };
    };
    try {
      const all = () => withWholeValues(read);
      return depth === 0 ? all() : asScriptFile(all);
    } catch (error) {
      if (depth === 0 || !(error instanceof UnreadableNesting)) throw error;
      return { expansions: [], copies: [] }; // the gate meets the same nesting in this script, and warns of it
    }
  }

  private unread(ref: ScriptRef, why: string): void {
    this.runs.push({ name: ref.word, unread: why });
    if (ref.use === "source") this.sourced.set(ref.word, null);
  }

  private one(ref: ScriptRef, from: From): void {
    const { depth } = from;
    if (ref.path === null) return this.unread(ref, "has a path kit cannot tell");
    this.paths.push(ref.path);
    const read = textOf(ref, ref.path, from.chmod);
    if (read.kind === "skip") return; // not a shell script, so not this gate's, changed or not
    const change = changedFirst(ref, depth, read.kind);
    if (change?.path && depth === 0) return void this.runs.push(writtenFirst(ref.word, change.by));
    if (change) this.unread(ref, `is or may be changed by \`${change.by}\` before it runs`);
    // The text on disk is not the text that runs. After a write of the typed command it is read all
    // the same: a danger in it is refused, as it is without that write.
    if (change?.path && !ref.earlier) return;
    if (read.kind === "text") return this.enter(ref, read, depth);
    if (read.kind === "unreadable") return this.unread(ref, read.why);
    const why = change ? null : missingFile(ref, from);
    if (why) this.unread(ref, why);
  }

  private enter(
    ref: ScriptRef,
    read: { text: string; real: string; cut: string | null },
    depth: number,
  ): void {
    const { scope } = ref;
    if (ref.use === "source") this.share(ref.word, read.text);
    // Text the command gave the script is part of the key: the file may be written and run again.
    const key = `${read.real}\0${scope.dir ?? ""}\0${effect(ref.changed)}`;
    const entries = this.entered.get(key) ?? [];
    if (entries.some((entry) => sameTexts(entry, ref.written))) return;
    const entry: Entry = { written: ref.written, paths: [] };
    this.entered.set(key, [...entries, entry]);
    this.count++;
    if (depth >= MAX_NESTING)
      return this.unread(ref, `is nested more than ${MAX_NESTING} scripts deep`);
    if (this.count > MAX_FILES)
      return this.unread(ref, `is past the ${MAX_FILES} scripts kit reads`);
    const run = { name: ref.word, text: "", dir: scope.dir ?? undefined };
    this.runs.push(run);
    // A script that is started has variables of its own; a sourced one shares the caller's.
    const sourced = ref.use === "source";
    const zero = sourced ? scope.zero : ref.path;
    const vars = sourced ? new Map(scope.vars) : new Map<string, string[] | null>();
    const inside = { dir: scope.dir, home: this.home, vars, self: ref.path, zero };
    if (!sourced) this.started.push({ run, script: read.text, vars });
    const from = this.paths.length;
    this.collect(read.text, inside, depth + 1, ref);
    entry.paths = this.paths.slice(from);
    const { text, part } = readable(read.text, vars); // the walk above filled `vars`
    run.text = text;
    for (const why of [read.cut, part]) if (why) this.unread(ref, why);
  }

  private share(word: string, text: string): void {
    const known = this.sourced.get(word);
    if (known !== null) this.sourced.set(word, [...(known ?? []), text]);
  }

  /** Mark each `.env` a started script writes in its own `mktemp -d` (install-gate-script-temp). */
  markTemp(command: string): void {
    for (const { run, script, vars } of this.started) {
      const marked = markOwnTemp(script, { typed: command, sourced: this.sourced, dir: run.dir });
      if (marked !== script) run.text = readable(marked, vars).text;
    }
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
  const collector = new Collector(home, cwd);
  collector.collect(command, { dir: cwd, home, vars: new Map(), self: null, zero: null }, 0);
  collector.markTemp(command);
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
async function rangeWhere(
  text: string,
  found: (part: string) => Promise<boolean>,
): Promise<{ from: number; to: number }> {
  const lines = text.split("\n");
  const holds = (from: number, to: number) => found(lines.slice(from, to).join("\n"));
  let from = 0;
  let to = lines.length;
  while (to - from > 1) {
    const middle = (from + to) >> 1;
    if (await holds(from, middle)) to = middle;
    else if (await holds(middle, to)) from = middle;
    else break;
  }
  return { from, to };
}

async function linesWhere(text: string, found: (part: string) => Promise<boolean>) {
  const { from, to } = await rangeWhere(text, found);
  return to - from > 1 ? `lines ${from + 1} to ${to}` : `line ${to}`;
}

/** Gate a part of a script file under a budget of its own; null when it nests past what kit reads. */
async function readPart<V extends Verdict>(
  text: string,
  dir: string | undefined,
  gate: Gate<V>,
  known?: GateDeps,
): Promise<{ result: V; unread: Refusal[] } | null> {
  const read = () => readingScriptFile(() => gate(text, dir, known));
  const part = await withinNestedBudget<Awaited<ReturnType<typeof read>> | null>(read, () => null);
  return part?.result.refusal === UNREADABLE_NESTING.refusal ? null : part;
}

/** Lines left out at most because they nest past what kit reads, so the rest of a script is read. */
const MAX_LEFT_OUT = 3;

/** `text` with the lines blanked that nest past what kit reads, or null when that does not help. */
async function withoutNesting<V extends Verdict>(
  text: string,
  dir: string | undefined,
  gate: Gate<V>,
): Promise<string | null> {
  const tooDeep = async (part: string) => (await readPart(part, dir, gate)) === null;
  const lines = text.split("\n");
  for (let i = 0; i < MAX_LEFT_OUT; i++) {
    const { from, to } = await rangeWhere(lines.join("\n"), tooDeep);
    lines.fill("", from, to);
    if (!(await tooDeep(lines.join("\n")))) return lines.join("\n");
  }
  return null;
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
  const named = unread.map((u) => ({ ...u, name: shown(u.name) }));
  // One that names a line tells the reader more than one that names a path only.
  const [first, ...rest] = [...named.filter((u) => u.where), ...named.filter((u) => !u.where)];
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

/** What gating one script gave, and the text it stands for. */
interface GatedScript<V> {
  text: string;
  result: V;
  unread: Refusal[];
  /** An action that stands only in a function nothing calls. */
  uncalled?: Refusal;
}

/**
 * Gate one script; null when nothing of it can be read. Lines that nest past what kit reads are left
 * out and warned of, so an action elsewhere in the script is still found.
 *
 * An action that stands only in a function nothing calls does not run, as when twenty scripts source
 * one library and one of them pushes: it is warned of. It is not left out, because kit may miss a
 * call (a name built from a variable).
 */
async function gateRun<V extends Verdict>(
  run: { text: string; dir: string | undefined },
  all: readonly string[],
  gate: Gate<V>,
): Promise<GatedScript<V> | null> {
  const { dir } = run;
  let { text } = run;
  let full = await readPart(text, dir, gate);
  if (!full) {
    const rest = await withoutNesting(text, dir, gate);
    full = rest === null ? null : await readPart(rest, dir, gate);
    if (rest === null || !full) return null;
    text = rest;
    full.unread.unshift(UNREADABLE_NESTING);
  }
  const { block, refusal, reason } = full.result;
  if (!block || !refusal) return { text, ...full };
  const called = withoutUncalled(text, all);
  const live = called === text ? null : await readPart(called, dir, gate);
  if (!live) return { text, ...full };
  if (live.result.block) return { text: called, ...live };
  return { text, ...live, uncalled: { refusal, reason } };
}

/** The line of one thing kit could not read; `text` is the script without the lines left out. */
function unreadAt(
  found: Refusal,
  run: { text: string },
  text: string,
  again: (part: string) => Promise<{ unread: Refusal[] } | null>,
): Promise<string> {
  const nested = found.refusal === UNREADABLE_NESTING.refusal;
  const same = (u: Refusal) => u.refusal === found.refusal && u.reason === found.reason;
  return linesWhere(
    nested ? run.text : text,
    async (part) => (await again(part))?.unread.some(same) ?? nested,
  );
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
  // A script read twice names its functions once.
  const all = [...new Set([command, ...runs.flatMap((run) => ("text" in run ? [run.text] : []))])];
  for (const run of runs) {
    if ("refused" in run) return { ...verdict, ...run.refused, block: true };
    if ("unread" in run) {
      unread.push({ name: run.name, why: run.unread });
      continue;
    }
    const read = await gateRun(run, all, gate);
    if (!read) {
      unread.push({ name: run.name, why: UNREADABLE_NESTING.reason });
      continue;
    }
    const known = replay(read.result.checked);
    const refusedAt = (refusal: RefusalClass | undefined) =>
      linesWhere(read.text, async (part) => {
        const result = (await readPart(part, run.dir, gate, known))?.result;
        return result?.block === true && result.refusal === refusal;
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
    unread.push(
      ...read.unread.map((found) => ({
        name: run.name,
        why: found.reason,
        where: () =>
          unreadAt(found, run, read.text, (part) => readPart(part, run.dir, gate, known)),
      })),
    );
    notes.push(...(read.result.notes ?? []).map((n) => `${run.name}: ${n}`));
  }
  const notice = await noticeOf(unread);
  return {
    ...verdict,
    ...(notes.length > 0 ? { notes } : {}),
    ...(notice ? { notice } : {}),
  };
}
