/**
 * Decoded or downloaded text that an interpreter runs as its program.
 *
 * `echo <b64> | base64 -d | sh`, `curl … | python3`, `wget -O- … | node` and
 * `zsh -c "$(… | base64 -d)"` passed `gate-bash` silently (kit-research
 * `clickfix-vs-kit-install-gate` M03, M04, M08, M09; `binance-2026-10-29-incident-vs-kit`). The
 * gate cannot read the program before it runs, so the owner chose to refuse it (fail closed)
 * rather than decode it and gate the result.
 *
 * A download from GitHub is triaged as its repository, as `curl … | sh` already was (#531). A
 * download from any other host is refused, for a shell as for any other interpreter: the owner
 * chose to stop exempting vanity installers (`curl https://mise.run | sh`), because nothing ties
 * that script to a repository triage could read. Download it, read it, then run the file.
 *
 * PowerShell's `irm <url> | iex` and `iex (irm <url>)` are the same shape and get the same answer.
 *
 * An interpreter that reads its program from an argument (`python3 -m json.tool`, `node -e …`,
 * `perl -ne …`, `bash -c …`, `python3 script.py`) reads the pipe as data, and is not a hit.
 *
 * Read without execution. Pure.
 */
import { bin, MAX_DEPTH } from "./install-gate-hooks.js";
import { deviceRedirect, socketReader, socketShell } from "./install-gate-net-shell.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import { backtickPairings, maskSubstitutions, type Pairing } from "./install-gate-substitutions.js";
import { shellPipelines, shellWords, shellWordValue } from "./install-gate-words.js";
import { powershellDownloadExecs } from "./utils/powershell-download-exec.js";

/** What a pipeline feeds an interpreter: GitHub refs to triage, and refusals. */
export interface PipedPayloads {
  refs: string[];
  refused: string[];
}

interface InternalPipedPayloads extends PipedPayloads {
  notes: string[];
}

interface Spec {
  /** Short options whose value is program text: a hit only when that text is a substitution. */
  code: string;
  /** Short options that take a value (glued, or the next word). */
  value: string;
  /** Long options that carry program text, and long options that take the next word. */
  codeLong: string[];
  valueLong: string[];
  /** A short option that makes the shell read its program from stdin despite arguments. */
  stdin?: string;
}

const SHELL: Spec = {
  code: "c",
  value: "oOC",
  codeLong: ["--command"],
  valueLong: ["--rcfile", "--init-file", "--init-command"],
  stdin: "s",
};
const PYTHON: Spec = { code: "cm", value: "WX", codeLong: [], valueLong: [] };
const NODE: Spec = {
  code: "ep",
  value: "rC",
  codeLong: ["--eval", "--print"],
  valueLong: ["--require", "--import", "--loader", "--experimental-loader", "--conditions"],
};
const PERL: Spec = { code: "eE", value: "", codeLong: [], valueLong: [] };
const RUBY: Spec = { code: "e", value: "rICE", codeLong: [], valueLong: [] };
const SHELL_NAMES = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish"]);

function specOf(head: string): Spec | null {
  if (SHELL_NAMES.has(head)) return SHELL;
  if (/^(python|pypy)(\d+(\.\d+)*)?$/.test(head)) return PYTHON;
  if (head === "node" || head === "nodejs") return NODE;
  if (head === "perl") return PERL;
  return head === "ruby" ? RUBY : null;
}

/** One pipeline stage: values for reading, raw words for substitutions, aligned. */
interface Stage {
  head: string;
  args: string[];
  raw: string[];
  /** `/dev/tcp` or `/dev/udp` when a redirect ties the stage to a network peer. */
  device: string | null;
}

const REDIRECT = /^(\d*(>>?|<<?<?)|&>>?|>&)(.*)$/;

/** Is `name` the bare name of a POSIX shell? */
export const isShellName = (name: string): boolean => SHELL_NAMES.has(name);

/** The raw words of a stage's command: redirects and leading assignments removed. */
export const commandWords = (text: string): string[] => splitRedirects(text).words;

/** A stage's raw words without its redirects, and what the redirects name. */
function splitRedirects(text: string): { words: string[]; targets: string[] } {
  const raw: string[] = [];
  const targets: string[] = [];
  const words = shellWords(text);
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    const r = REDIRECT.exec(w);
    if (!r) raw.push(w);
    // `> file`, `>& file`, `5<> file`: the target is the next word.
    else targets.push(/^[&>]?$/.test(r[3]!) ? (words[++i] ?? "") : r[3]!.replace(/^[&>]/, ""));
  }
  let start = 0;
  while (start < raw.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(raw[start]!)) start++;
  return { words: raw.slice(start), targets };
}

function stageOf(text: string): Stage | null {
  const { words: raw, targets } = splitRedirects(text);
  const { argv } = unwrapCommandWrappers(raw.map(shellWordValue));
  if (argv.length === 0) return null;
  const from = raw.length - argv.length;
  const device = deviceRedirect(targets.map(shellWordValue));
  return { head: bin(argv[0]!), args: argv.slice(1), raw: raw.slice(from + 1), device };
}

/** curl writes to stdout unless `-o <file>` / `-O` names a file. */
const CURL_VALUE = "AbcCdDeEFHKmoPQrtTuUwxXyYz";

function curlToStdout(args: string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--remote-name" || a === "--remote-name-all") return false;
    const long = /^--output(?:=(.*))?$/.exec(a);
    if (long) return (long[1] ?? args[i + 1]) === "-";
    if (!/^-[A-Za-z]/.test(a)) continue;
    for (let k = 1; k < a.length; k++) {
      const letter = a[k]!;
      if (letter === "O") return false;
      if (!CURL_VALUE.includes(letter)) continue;
      const value = k + 1 < a.length ? a.slice(k + 1) : args[++i];
      if (letter === "o") return value === "-";
      break;
    }
  }
  return true;
}

/** wget writes to stdout only with `-O -` (or `-O /dev/stdout`). */
function wgetToStdout(args: string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const m = /^--output-document(?:=(.*))?$/.exec(a) ?? /^-[A-Za-z]*O(.*)$/.exec(a);
    if (!m) continue;
    const value = m[1] || args[i + 1];
    return value === "-" || value === "/dev/stdout";
  }
  return false;
}

const URL_RE = /^https?:\/\//i;

/** A stage whose stdout is decoded or downloaded text: its name, and any URLs it fetches. */
function producerOf(stage: Stage): { name: string; urls: string[] } | null {
  const { head, args } = stage;
  if (head === "base64" && args.some((a) => a === "--decode" || /^-[A-Za-z]*[dD]/.test(a))) {
    return { name: args.includes("--decode") ? "base64 --decode" : "base64 -d", urls: [] };
  }
  const socket = socketReader(head, args) ?? stage.device;
  if (socket) return { name: socket, urls: [] };
  const fetch = (head === "curl" && curlToStdout(args)) || (head === "wget" && wgetToStdout(args));
  return fetch ? { name: head, urls: args.filter((a) => URL_RE.test(a)) } : null;
}

/** What one option says: stdin is the program, the program text follows, or a value follows. */
interface Cluster {
  stdin: boolean;
  code?: "glued" | "next";
  skip: boolean;
}

/** One short-option cluster (`-uc`, `-Wignore`). */
function shortCluster(a: string, spec: Spec): Cluster {
  let stdin = false;
  for (let k = 1; k < a.length; k++) {
    const letter = a[k]!;
    if (spec.stdin === letter) stdin = true;
    if (spec.code.includes(letter)) {
      return { stdin, code: k + 1 < a.length ? "glued" : "next", skip: false };
    }
    if (spec.value.includes(letter)) return { stdin, skip: k + 1 === a.length };
  }
  return { stdin, skip: false };
}

/** A long option, read like a short-option cluster. */
function longOption(a: string, spec: Spec): Cluster {
  if (spec.codeLong.includes(a)) return { stdin: false, code: "next", skip: false };
  if (spec.codeLong.some((l) => a.startsWith(`${l}=`))) {
    return { stdin: false, code: "glued", skip: false };
  }
  return { stdin: false, skip: spec.valueLong.includes(a) };
}

/** How an interpreter stage reads its program: stdin, an argument, or the index of its text. */
function programSource(stage: Stage, spec: Spec): "stdin" | "argument" | number {
  let stdin = false;
  for (let i = 0; i < stage.args.length; i++) {
    const a = stage.args[i]!;
    if (a === "-") return "stdin";
    if (a === "--") return stdin || i + 1 === stage.args.length ? "stdin" : i + 1;
    if (!/^[-+][A-Za-z-]/.test(a)) return stdin ? "stdin" : i;
    const option = a.startsWith("--") ? longOption(a, spec) : shortCluster(a, spec);
    stdin ||= option.stdin;
    if (option.code) return option.code === "glued" ? "argument" : i + 1;
    if (option.skip) i++;
  }
  return "stdin";
}

/**
 * How a shell stage (`bash`, `sudo sh -s`, `zsh -c '…'`) reads its program: from stdin, from an
 * argument, or from the argument at this index of `args`. Null when the stage runs no shell.
 */
export function shellProgram(
  text: string,
): { args: string[]; source: "stdin" | "argument" | number } | null {
  const stage = stageOf(text);
  if (!stage || !SHELL_NAMES.has(stage.head)) return null;
  return { args: stage.args, source: programSource(stage, SHELL) };
}

const readsProgramFromStdin = (text: string): boolean => shellProgram(text)?.source === "stdin";

const PLACEHOLDER = /\u0000kitsub(\d+)\u0000/g;

interface Producer {
  name: string;
  urls: string[];
}

/** What a pipeline scan knows of the substitutions its placeholders name. */
type Known = Pick<Substituted, "producers" | "written">;

/** `command` with each substitution replaced by a one-word placeholder, and what each one ran. */
interface Substituted {
  masked: string;
  subs: string[];
  /** The producer behind each substitution, its own or that of one inside it. */
  producers: (Producer | null)[];
  /** The body of each `>(…)`, by placeholder index: it reads what the stage writes. */
  written: Map<number, string>;
}

/** A substitution can hold spaces and pipes, so each one becomes a single word first. */
function substituted(command: string, pair: Pairing): Substituted {
  const outward = new Set<number>();
  const word = (index: number, opener = "") => {
    if (opener === ">") outward.add(index);
    return `\u0000kitsub${index}\u0000`;
  };
  const { masked, bodies } = maskSubstitutions(command, "$<>", word);
  const subs = [...bodies];
  const maskBackticks = (text: string) => {
    let out = "";
    let from = 0;
    for (const { text: body, index } of pair(text)) {
      out += text.slice(from, index) + word(subs.push(body) - 1);
      from = index + body.length + 2;
    }
    return out + text.slice(from);
  };
  for (let i = 0; i < bodies.length; i++) subs[i] = maskBackticks(bodies[i]!);
  const text = maskBackticks(masked);
  const producers: (Producer | null)[] = subs.map((sub) => {
    for (const stages of shellPipelines(sub)) {
      for (const stage of stages.map(stageOf)) {
        const found = stage && producerOf(stage);
        if (found) return found;
      }
    }
    return null;
  });
  // A placeholder names a substitution inside this one, however deep: carry its producer up.
  const waiting = new Map<number, number>();
  subs.forEach((sub, outer) => {
    for (const m of sub.matchAll(PLACEHOLDER)) waiting.set(Number(m[1]), outer);
  });
  for (let i = 0; i < subs.length; i++) {
    let at = i;
    for (let up = waiting.get(at); up !== undefined; up = waiting.get(at)) {
      if (!producers[at] || producers[up]) break;
      producers[up] = producers[at]!;
      at = up;
    }
  }
  const written = new Map([...outward].map((index) => [index, subs[index]!]));
  return { masked: text, subs, producers, written };
}

/** The producer behind a `$(…)`, backtick or `<(…)` in a raw word, if any. */
function substitutedProducer(
  word: string,
  producers: readonly (Producer | null)[],
): Producer | null {
  for (const m of word.matchAll(PLACEHOLDER)) {
    const found = producers[Number(m[1])];
    if (found) return found;
  }
  return null;
}

/** `github:<owner>/<repo>` for a github.com or raw.githubusercontent.com URL, else null. */
export function githubRepoRef(rawUrl: string): string | null {
  try {
    const u = new URL(rawUrl.replace(/[),.]+$/, ""));
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    if (host !== "github.com" && host !== "raw.githubusercontent.com") return null;
    const [owner, repo] = u.pathname.split("/").filter(Boolean);
    const name = repo?.replace(/\.git$/, "");
    if (!owner || !name || !/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(name)) return null;
    return `github:${owner}/${name}`;
  } catch {
    return null;
  }
}

const MOVING_REFS = new Set(["main", "master", "head", "develop", "trunk"]);
const FULL_SHA = /^[0-9a-f]{40}$/i;

/**
 * The moving branch/HEAD ref segment in a GitHub raw/script URL (e.g. `/main/`, `/HEAD/`,
 * `/refs/heads/main/`), or null when pinned to a 40-char commit SHA, a tag, or another host.
 */
export function movingRefInUrl(rawUrl: string): string | null {
  try {
    const u = new URL(rawUrl.replace(/[),.]+$/, ""));
    const host = u.hostname.toLowerCase().replace(/^www\./, "");
    const parts = u.pathname.split("/").filter(Boolean);
    let rest: string[];
    if (host === "raw.githubusercontent.com") rest = parts.slice(2);
    else if (host === "github.com" && (parts[2] === "raw" || parts[2] === "blob"))
      rest = parts.slice(3);
    else return null;
    if (rest.length < 2) return null;
    if (rest[0] === "refs" && rest[1] === "heads" && rest[2]) return `refs/heads/${rest[2]}`;
    const ref = rest[0]!;
    if (FULL_SHA.test(ref)) return null;
    return MOVING_REFS.has(ref.toLowerCase()) ? ref : null;
  } catch {
    return null;
  }
}

/** A moving-ref note for a GitHub script URL, or null when pinned. */
export function movingRefNote(rawUrl: string): string | null {
  const repo = githubRepoRef(rawUrl);
  const moving = movingRefInUrl(rawUrl);
  if (!repo || !moving) return null;
  return `fetched script from ${repo} uses a moving ref (${moving}); pin to a full 40-char commit SHA so the script cannot change after triage`;
}

function record(
  out: InternalPipedPayloads,
  producer: { name: string; urls: string[] },
  interp: string,
): void {
  const refs = producer.urls.map(githubRepoRef).filter((r): r is string => r !== null);
  if (refs.length > 0) {
    out.refs.push(...refs);
    for (const u of producer.urls) {
      const note = movingRefNote(u);
      if (note) out.notes.push(note);
    }
    return;
  }
  out.refused.push(`piped-payload:${producer.name} | ${interp}`);
}

/** `eval "$(…)"` and `source <(…)` run their argument as shell text. */
function evalStage(
  stage: Stage,
  producers: readonly (Producer | null)[],
  out: InternalPipedPayloads,
): void {
  if (stage.head !== "eval" && stage.head !== "source" && stage.head !== ".") return;
  for (const word of stage.raw) {
    const producer = substitutedProducer(word, producers);
    if (producer) record(out, producer, stage.head);
  }
}

function scanPipeline(
  stages: string[],
  { producers, written }: Known,
  out: InternalPipedPayloads,
  source: Producer | null = null,
  depth = 0,
): void {
  let upstream = source;
  for (const text of stages) {
    const stage = stageOf(text);
    if (!stage) continue;
    evalStage(stage, producers, out);
    runStage(stage, upstream, producers, out);
    upstream = upstream ?? producerOf(stage);
    scanWritten(text, upstream ?? downloader(stage), { producers, written }, out, depth);
  }
}

/** An interpreter whose program is downloaded or decoded text: piped in, or as its argument. */
function runStage(
  stage: Stage,
  upstream: Producer | null,
  producers: readonly (Producer | null)[],
  out: InternalPipedPayloads,
): void {
  const spec = specOf(stage.head);
  const program = spec ? programSource(stage, spec) : null;
  const input = stage.device ? { name: stage.device, urls: [] } : upstream;
  if (program === "stdin" && input) record(out, input, stage.head);
  const socket = socketShell(stage.head, stage.args, readsProgramFromStdin);
  if (socket) record(out, { name: socket.tool, urls: [] }, socket.shell);
  if (typeof program === "number" && program < stage.raw.length) {
    const producer = substitutedProducer(stage.raw[program]!, producers);
    if (producer) record(out, producer, stage.head);
  }
}

/** curl or wget, wherever it writes: `-o >(bash)` and `> >(bash)` hand the download to the shell. */
function downloader({ head, args }: Stage): Producer | null {
  if (head !== "curl" && head !== "wget") return null;
  return { name: head, urls: args.filter((a) => URL_RE.test(a)) };
}

/** `curl … | tee >(bash)`: each `>(…)` in the stage reads what the stage was given or fetched. */
function scanWritten(
  text: string,
  source: Producer | null,
  known: Known,
  out: InternalPipedPayloads,
  depth: number,
): void {
  if (!source || known.written.size === 0) return;
  for (const m of text.matchAll(PLACEHOLDER)) {
    const body = known.written.get(Number(m[1]));
    if (body === undefined) continue;
    if (depth >= MAX_DEPTH) record(out, source, ">(…)");
    else for (const s of shellPipelines(body)) scanPipeline(s, known, out, source, depth + 1);
  }
}

function scanPipedPayloads(command: string): InternalPipedPayloads {
  const out: InternalPipedPayloads = { refs: [], refused: [], notes: [] };
  if (!command || command.length > 100_000) return out;
  const pairings = backtickPairings(command);
  for (const pair of pairings.length > 0 ? pairings : [() => []]) {
    const { masked, subs, ...known } = substituted(command, pair);
    for (const text of [masked, ...subs]) {
      for (const stages of shellPipelines(text)) scanPipeline(stages, known, out);
    }
  }
  // PowerShell (`irm … | iex`, `iex (irm …)`), read as text: its quoting is not POSIX, and it
  // runs the same inside `powershell -c "…"` (kit-research `decepticon-vs-kit`).
  for (const ps of powershellDownloadExecs(command)) {
    record(out, { name: ps.download, urls: ps.urls }, ps.exec);
  }
  return {
    refs: [...new Set(out.refs)],
    refused: [...new Set(out.refused)],
    notes: [...new Set(out.notes)],
  };
}

/** Decoded or downloaded text that `command` pipes or substitutes into an interpreter. */
export function pipedPayloads(command: string): PipedPayloads {
  const { refs, refused } = scanPipedPayloads(command);
  return { refs, refused };
}

/** Add `command`'s piped payloads to an install probe: refs to triage, refusals as unverifiable. */
export function notePipedPayloads(
  command: string,
  probe: { isInstall: boolean; refs: string[]; unverifiable: string[]; notes?: string[] },
): void {
  const { refs, refused, notes } = scanPipedPayloads(command);
  if (refs.length + refused.length === 0) return;
  probe.isInstall = true;
  probe.refs.push(...refs);
  probe.unverifiable.push(...refused);
  if (probe.notes && notes.length > 0) probe.notes.push(...notes);
}
