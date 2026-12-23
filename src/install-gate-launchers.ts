/**
 * The command a known launcher runs, handed to every check.
 *
 * `git push --force` was refused and `kit run -- git push --force`, `mise exec -- …`, `stdbuf -o0 …`
 * and `watch '…'` passed: only package installs were read there (`install-gate-launcher-argv`).
 * The text is written once more without the launchers, `mise exec -- curl … | sh` as `curl … | sh`,
 * and that text stands beside the command as typed (`splitHeredocs`), so each check reads it as it
 * reads any other command, pipes, variables and `cd` included.
 *
 * Shell text (`nix-shell --run '…'`, `watch '…'`) is written as `sh -c '…'`. An option kit does not
 * know is read both with and without a value. A word is read once for each launcher, so a long chain
 * costs no more than its length. What would need more readings than `MAX_READINGS` throws
 * `UnreadableNesting`, and the gate refuses.
 *
 * A program kit does not know is read after its `--`, unless what stands there is data
 * (`git log -- path`) or runs on another machine.
 *
 * Declared limits: an unknown launcher without `--`, and one that runs a script or task by name
 * (`npm run x`, `poetry run task`).
 * Read without execution. Pure.
 */
import { REMOTE_CARRIERS } from "./gate-bash-remote.js";
import { bin, quoteWord, WRAPPERS } from "./install-gate-hooks.js";
import { DATA_OPERANDS } from "./install-gate-launcher-argv.js";
import { LAUNCHER_NAMES, launcherSpecs, type Launcher } from "./install-gate-launcher-specs.js";
import {
  NestedBudget,
  UNREADABLE_NESTING,
  UnreadableNesting,
} from "./install-gate-nested-budget.js";
import { quotedCommandBodies } from "./install-gate-quoted.js";
import { inScriptFile, warnsOnly } from "./install-gate-script-rule.js";
import { calledText, commandAt } from "./install-gate-shell-calls.js";
import { shellCommands } from "./install-gate-shell-commands.js";
import { withVariables } from "./install-gate-shell-vars.js";
import { maskSubstitutions, substitutionBodies } from "./install-gate-substitutions.js";
import { shellWords, shellWordValue } from "./install-gate-words.js";
import { isWrapper, wrapperCommandStart } from "./install-gate-wrappers.js";

/** Readings of one command, and texts of one decision, before kit gives up and refuses. */
const MAX_READINGS = 32;

/** A text without any launcher's name is not read further. */
const LAUNCHER_NAMED = new RegExp(
  `(?<![\\w-])(?:${LAUNCHER_NAMES.join("|")})(?![\\w])|\\s--\\s`,
  "i",
);

const has = (list: string | undefined, name: string) =>
  list !== undefined && list.split(" ").includes(name);

/** What a launcher's words lead to: a command that starts at a word, or whole command lines. */
interface Found {
  commands: number[];
  lines: string[];
}

/** How one option goes on: the words it may take, or the command it holds. */
interface OptionRead {
  widths: number[];
  /** Shell text, or "" when it is the next word. */
  text?: string;
  rest?: true;
}

const REST: OptionRead = { widths: [], rest: true };

/** `-n5`, `-qc '…'`: the letters up to the first that takes a value or that kit does not know. */
function cluster(spec: Launcher, value: string): OptionRead {
  for (let i = 1; i < value.length; i++) {
    const name = value[i]!;
    if (has(spec.flags, name)) continue;
    if (has(spec.text, name)) return { widths: [], text: value.slice(i + 1) };
    if (has(spec.rest, name)) return REST;
    if (has(spec.values, name)) return { widths: [i + 1 < value.length ? 1 : 2] };
    return { widths: [1, 2] };
  }
  return { widths: [1] };
}

function optionOf(spec: Launcher, value: string): OptionRead {
  const equals = value.indexOf("=");
  const name = value.slice(0, equals < 0 ? undefined : equals).replace(/^--?/, "");
  if (has(spec.rest, name)) return REST;
  if (has(spec.text, name)) return { widths: [], text: equals < 0 ? "" : value.slice(equals + 1) };
  if (equals > 0) return { widths: [1] };
  if (has(spec.pairs, name)) return { widths: [3] };
  if (has(spec.values, name)) return { widths: [2] };
  if (has(spec.flags, name)) return { widths: [1] };
  return value.startsWith("--") ? { widths: [1, 2] } : cluster(spec, value);
}

const shellText = (word: string) => `sh -c ${word}`;

/** Where a reading of a launcher's words stands. */
interface State {
  i: number;
  /** The subcommand is still to come. */
  verb: boolean;
  /** The launcher's own words that are still to come. */
  operands: number;
}

/** Reads one launcher's words up to `end`. */
class LauncherReader {
  readonly found: Found = { commands: [], lines: [] };
  /** The commands of a launcher that takes several: all of them run, so they are one text. */
  private readonly each: string[] = [];
  private readonly seen = new Set<string>();

  constructor(
    private readonly spec: Launcher,
    private readonly raw: readonly string[],
    private readonly values: readonly string[],
    private readonly end = values.length,
  ) {}

  read(start: number): Found {
    const { verbs, operands = 0 } = this.spec;
    const open: State[] = [{ i: start, verb: verbs !== undefined, operands }];
    for (let state = open.pop(); state; state = open.pop()) {
      const key = `${state.i} ${state.verb} ${state.operands}`;
      if (this.seen.has(key) || state.i >= this.end) continue;
      this.seen.add(key);
      open.push(...this.step(state));
    }
    if (this.each.length > 0) this.found.lines.push(this.each.join("; "));
    return this.found;
  }

  private step(state: State): State[] {
    const { i, verb, operands } = state;
    const value = this.values[i]!;
    const redirect = /^(?:\d*|&)[<>]+&?(.*)/s.exec(this.raw[i]!);
    if (redirect) return [{ ...state, i: i + (redirect[1] ? 1 : 2) }];
    if (value === "--") {
      if (!verb) this.run(i + 1 + operands);
      return [];
    }
    if (value.startsWith("-") && value.length > 1) return this.option(state, value);
    if (verb) return has(this.spec.verbs, value) ? [{ i: i + 1, verb: false, operands }] : [];
    if (operands > 0) return [{ i: i + 1, verb, operands: operands - 1 }];
    return this.word(i, value);
  }

  private option(state: State, value: string): State[] {
    const { widths, text, rest } = optionOf(this.spec, value);
    const { i } = state;
    if (rest) this.run(i + 1);
    if (text === undefined) return widths.map((width) => ({ ...state, i: i + width }));
    const word = text ? quoteWord(text) : this.raw[i + 1];
    if (word) this.found.lines.push(shellText(word));
    // `nodemon --exec git push`: words that no quotes hold together.
    if (!text && !/\s/.test(this.values[i + 1] ?? "")) this.run(i + 1);
    return [{ ...state, i: i + (text ? 1 : 2) }];
  }

  /** A word that is no option: the command, unless the launcher only runs what is marked. */
  private word(i: number, value: string): State[] {
    const { maybe, marked, onward, each } = this.spec;
    if (each) this.each.push(shellText(this.raw[i]!));
    else if (!marked) this.run(i);
    const goesOn = each || marked || onward || (maybe !== undefined && value === maybe);
    return goesOn ? [{ i: i + 1, verb: false, operands: 0 }] : [];
  }

  private run(i: number): void {
    if (i < this.end) this.found.commands.push(i);
  }
}

const PARALLEL: Launcher = {
  flags: "k v q X m 0 r t u bar eta",
  values: "j jobs n N L a colsep d I S P s",
};

/** `parallel git push ::: a b` runs the command with each word; with no command, each word. */
function parallel(raw: readonly string[], values: readonly string[], start: number): Found {
  const at = values.findIndex((v, i) => i >= start && /^::::?\+?$/.test(v));
  const end = at < 0 ? values.length : at;
  const { commands } = new LauncherReader(PARALLEL, raw, values, end).read(start);
  // Without `:::` the arguments, or the commands, come on standard input.
  if (at < 0) return { commands, lines: commands.length === 0 ? ["sh"] : [] };
  const args = raw.slice(at + 1);
  if (commands.length === 0) return { commands, lines: [args.map(shellText).join("; ")] };
  const lines = commands.flatMap((command) => {
    const line = values.slice(command, end).join(" ");
    return args
      .map(shellWordValue)
      .map((arg) => (line.includes("{}") ? line.replaceAll("{}", () => arg) : `${line} ${arg}`));
  });
  return { commands: [], lines: [lines.map((line) => shellText(quoteWord(line))).join("; ")] };
}

/** Programs whose words after `--` are data, or a command another machine runs. */
const NOT_LAUNCHERS = new Set([
  ...DATA_OPERANDS,
  ...REMOTE_CARRIERS.keys(),
  ...["sed", "awk", "find", "jq", "less", "more", "man", "tee", "gh", "curl", "wget", "tar"],
  ...["cut", "tr", "uniq", "cmp", "comm", "du", "df", "install", "truncate", "shred", "unlink"],
  ...["cd", "pushd", "popd", "source", ".", "export", "local", "declare", "typeset", "readonly"],
  ...["unset", "read", "type", "alias", "trap", "wait", "exit", "return", "shift", "getopts"],
]);

/** `foo -- git push --force`: a program kit does not know, and the command it is handed. */
function afterDashes(head: string, values: readonly string[], i: number): Found | null {
  if (NOT_LAUNCHERS.has(head)) return null;
  const at = values.indexOf("--", i + 1);
  // `task nudge -- --json`: options for the program, and no command starts with a dash.
  const next = at < 0 ? -1 : values.findIndex((v, k) => k > at && v !== "--");
  return next < 0 || values[next]!.startsWith("-") ? null : { commands: [next], lines: [] };
}

const KIT_ENTRY = /(?:^|[\\/])cli\.[cm]?js$/;
const ASSIGNMENT = /^[A-Za-z_]\w*=/;

/** What the launcher at `values[i]` runs, or null when the word is no launcher. */
function launchedAt(raw: readonly string[], values: readonly string[], i: number): Found | null {
  const head = bin(values[i]!).replace(/(?<=.)@.*$/, ""); // `npx sandstream-kit@8 run -- …`
  if (head === "parallel") return parallel(raw, values, i + 1);
  // `node dist/cli.js run -- …` is kit.
  const entry = head === "node" && KIT_ENTRY.test(values[i + 1] ?? "");
  const specs = launcherSpecs(entry ? "kit" : head);
  if (specs.length === 0) return afterDashes(head, values, i);
  const all = specs.map((spec) => new LauncherReader(spec, raw, values).read(i + (entry ? 2 : 1)));
  return { commands: all.flatMap((f) => f.commands), lines: all.flatMap((f) => f.lines) };
}

/** The index after the wrapper at `values[i]` and what it sets, or -1 when kit cannot place it. */
function afterWrapper(values: readonly string[], i: number, head: string): number {
  const unverifiable: string[] = [];
  const at = wrapperCommandStart(values, i + 1, head, unverifiable);
  return unverifiable.length > 0 ? -1 : at;
}

/** A command reached behind launchers: where it starts, and the words kept before it. */
interface Reached {
  i: number;
  kept: string;
}

/** Follows one command's words from `start` through every launcher. */
class Follower {
  readonly lines: string[] = [];
  private readonly seen = new Set<number>();
  private readonly values: readonly string[];

  constructor(private readonly raw: readonly string[]) {
    this.values = raw.map(shellWordValue);
  }

  /** The command lines the launchers run, without the launchers; none when there is no launcher. */
  follow(start: number): string[] {
    const open: Reached[] = [{ i: start, kept: "" }];
    for (let at = open.pop(); at; at = open.pop()) {
      if (this.seen.has(at.i) || at.i >= this.values.length) continue;
      this.seen.add(at.i);
      open.push(...this.next(at, start));
    }
    return this.lines;
  }

  private next({ i, kept }: Reached, start: number): Reached[] {
    const raw = this.raw[i]!;
    const head = bin(this.values[i]!);
    // `command -v watch` asks where a program is and runs nothing.
    if (head === "command" && /^-\w*[vV]/.test(this.values[i + 1] ?? "")) return [];
    if (ASSIGNMENT.test(raw)) return [{ i: i + 1, kept: `${kept}${raw} ` }];
    const at = isWrapper(head) ? afterWrapper(this.values, i, head) : -1;
    if (at > 0) return [{ i: at, kept: kept + this.wrapperKept(head, i, at) }];
    const found = launchedAt(this.raw, this.values, i);
    if (found && found.commands.length + found.lines.length > 0) {
      this.dropped = true;
      for (const line of found.lines) this.add(kept + line);
      // The first word is read first: it keeps the most of what stands before the command.
      return found.commands.sort((a, b) => b - a).map((command) => ({ i: command, kept }));
    }
    if (this.dropped && i > start) this.add(kept + this.commandFrom(i));
    return [];
  }

  /** `env`, `sudo`: every check reads through them, and what they set counts. Others are left out. */
  private wrapperKept(head: string, from: number, to: number): string {
    if (WRAPPERS.has(head)) return `${this.raw.slice(from, to).join(" ")} `;
    this.dropped = true;
    return "";
  }

  private dropped = false;

  /** `watch 'git push'`: a first word with a space in it is a command line of its own. */
  private commandFrom(i: number): string {
    const first = this.raw[i]!;
    return /\s/.test(this.values[i]!) ? shellText(first) : this.raw.slice(i).join(" ");
  }

  private add(line: string): void {
    this.lines.push(line);
    if (this.lines.length > MAX_READINGS) throw new UnreadableNesting();
  }
}

/** The command lines that launchers at the start of `words` run; none when no launcher stands there. */
export const launchedLines = (words: readonly string[]): string[] =>
  new Follower(words.map(quoteWord)).follow(0);

/** Whether `words` start with a launcher whose command is read. */
export const launches = (words: readonly string[]): boolean => launchedLines(words).length > 0;

/** One command of a text whose launchers were read: where it stands and what it can be. */
interface Launched {
  from: number;
  to: number;
  lines: string[];
}

function launchedIn(text: string): Launched[] {
  const out: Launched[] = [];
  let from = 0;
  for (const { text: segment, typed } of shellCommands(text)) {
    const at = text.indexOf(typed, from);
    if (at < 0) continue;
    from = at + typed.length;
    if (!LAUNCHER_NAMED.test(segment)) continue;
    const words = shellWords(segment);
    const start = commandAt(words);
    const lead = words.slice(0, start).join(" ");
    const lines = new Follower(words).follow(start).map((line) => `${lead} ${line} `);
    if (lines.length > 0) out.push({ from: at, to: from, lines });
  }
  return out;
}

/**
 * `text` without its launchers, once for each way to read them. Its substitutions are one word each
 * meanwhile: a quote in `"$(cd "$d" && pwd)/x.sh"` does not end the word around it.
 */
function withoutLaunchers(full: string): string[] {
  if (!LAUNCHER_NAMED.test(full)) return [];
  const { masked: text, bodies } = maskSubstitutions(full, "$", (i) => `\u0006${i}\u0006`);
  const unmasked = (part: string): string =>
    part.replace(/\u0006(\d+)\u0006/g, (_m, i: string) => `$(${unmasked(bodies[+i] ?? "")})`);
  const launched = launchedIn(text);
  const readings = Math.max(0, ...launched.map((l) => l.lines.length));
  return Array.from({ length: readings }, (_, reading) => {
    let last = 0;
    const parts = launched.map(({ from, to, lines }) => {
      const before = text.slice(last, from);
      last = to;
      return before + lines[Math.min(reading, lines.length - 1)]!;
    });
    return unmasked(parts.join("") + text.slice(last));
  });
}

/**
 * `launchedTexts`, or null for a script file that holds too many launchers. It is warned of and read
 * as it stands: a push on its next line must not hide behind them.
 */
function launchedOrNull(texts: readonly string[]): string[] | null {
  try {
    return launchedTexts(texts);
  } catch (error) {
    if (error instanceof UnreadableNesting && warnsOnly(UNREADABLE_NESTING)) return null;
    throw error;
  }
}

/** The last answer: several of the gate's readers ask for the same command. */
let last = { key: "", written: [] as string[], texts: [] as string[] };

/**
 * `command` as the shell runs it, where that differs from the text typed: with its variables written
 * in, and without its launchers. Each is a copy of the whole command, so what counts installs or
 * follows files does not count it twice.
 */
export function copiesOf(command: string): string[] {
  // Asked each time: in a script file it also says what it could not read.
  const written = withVariables(command);
  const key = `${inScriptFile()} ${command}`;
  // The same command can be written out in two ways, so the texts are compared and not only counted.
  const same =
    written.length === last.written.length && written.every((t, i) => t === last.written[i]);
  if (last.key === key && same) return last.texts;
  const launched = launchedOrNull([command, ...written]);
  if (!launched) return written; // not kept: the next reader warns of it too
  // `f(){ kit run -- "$@"; }; f git push`: without the launcher, `f` runs what it is given.
  const called = withLaunched(launched.map(calledText).filter(Boolean));
  const texts = [...written, ...launched, ...called];
  last = { key, written, texts };
  return texts;
}

/** `texts`, and what the launchers in them run: `trap 'kit run -- …' EXIT`, `echo '…' | sh`. */
export function withLaunched(texts: readonly string[]): string[] {
  return [...texts, ...(launchedOrNull(texts) ?? [])];
}

/**
 * What the launchers in `texts` run, as texts of their own: also in a substitution, in a shell's
 * `-c` text, and behind a launcher in such a text.
 */
export function launchedTexts(texts: readonly string[]): string[] {
  const budget = new NestedBudget();
  const known = new Set(texts);
  const out: string[] = [];
  const open = texts.filter((text) => LAUNCHER_NAMED.test(text));
  const add = (text: string) => {
    if (known.has(text)) return;
    budget.spend(text.length);
    known.add(text);
    open.push(text);
  };
  for (let text = open.pop(); text !== undefined; text = open.pop()) {
    for (const found of withoutLaunchers(text)) {
      if (!known.has(found)) out.push(found);
      add(found);
    }
    [...substitutionBodies(text), ...quotedCommandBodies(text)].forEach(add);
  }
  return out;
}
