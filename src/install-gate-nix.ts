/**
 * Nix installs go through the install gate (kit-research `magpie-vs-kit`, Plan 5).
 *
 * `nix profile install github:owner/repo`, `nix run github:…`, `nix shell github:…`, `nix develop
 * github:…` and `nix-env -i -f <github tarball>` fetch a repository, build it and put its program
 * on the machine (or run it at once), and the gate passed them with exit 0. A source on GitHub is
 * a git-source install, routed like `skills add owner/repo`: a `github:owner/repo` ref that
 * `gateInstall` triages with `kit triage repo`. A source kit cannot read (another host, a flake
 * registry name other than `nixpkgs`, `--expr`) is refused as `nix-source:`, fail-closed.
 *
 * nixpkgs (`nixpkgs#hello`, `nix-env -iA nixpkgs.hello`, `nix-env -i hello` from the default
 * channel) is a curated package set kit has no triage for: a note names it and nothing is refused.
 * A local flake or file (`.`, `./x`, `path:`, `/nix/store/…`) is the user's own code and passes.
 * Pure: the command words are read, nothing is fetched or evaluated.
 */
import type { GemProbe } from "./install-gate-gem.js";
import { ownerRepoArg } from "./install-gate-repos.js";

/** What the gate records from a Nix command: refs, refusals, and notes for nixpkgs. */
export interface NixProbe extends GemProbe {
  notes: string[];
}

type Source = { ref: string } | { unverifiable: string } | { nixpkgs: string } | { local: true };

/** Options (of `nix` and its subcommands) whose next word or two are their value. */
const VALUE_ARITY = new Map<string, number>([
  ["--option", 2],
  ["--arg", 2],
  ["--argstr", 2],
  ["--override-input", 2],
  ["--override-flake", 2],
  ["--extra-experimental-features", 1],
  ["--experimental-features", 1],
  ["--store", 1],
  ["--eval-store", 1],
  ["-I", 1],
  ["--include", 1],
  ["--log-format", 1],
  ["--profile", 1],
  ["-p", 1],
  ["--priority", 1],
  ["--inputs-from", 1],
  ["--reference-lock-file", 1],
  ["--output-lock-file", 1],
  ["--max-jobs", 1],
  ["-j", 1],
  ["--cores", 1],
  ["--keep", 1],
  ["-k", 1],
  ["--unset", 1],
  ["-u", 1],
  ["--chdir", 1],
  ["--phase", 1],
  ["--file", 1],
  ["-f", 1],
  ["--expr", 1],
  ["-E", 0],
]);

/** Subcommands that fetch and install or run an installable, with how many installables they take. */
const VERBS: Record<string, "many" | "one"> = {
  "profile install": "many",
  "profile add": "many",
  shell: "many",
  run: "one",
  develop: "one",
};

const NIXPKGS = /^(?:flake:)?nixpkgs(?:\/[\w.-]+)?$|^github:nixos\/nixpkgs(?:[/?]|$)|^channel:/i;
const LOCAL = /^(?:\.|\/|~|path:|git\+file:|file:|tarball\+file:)/;

function display(word: string): string {
  const shown = word.replace(/^((?:[a-z+]+:)?\/\/)[^/@]*@/i, "$1[redacted]@");
  return shown.length > 120 ? `${shown.slice(0, 117)}...` : shown;
}

/** `github:owner/repo[/ref][?query]` as owner/repo; a `host=` query names another server. */
function githubScheme(base: string, query: string): string | null {
  const m = /^github:([^/]+)\/([^/]+)(?:\/.*)?$/i.exec(base);
  if (!m || /(?:^|&)host=/i.test(query)) return null;
  return ownerRepoArg(`${m[1]}/${m[2]}`);
}

/** A git, tarball or archive URL on github.com as owner/repo. */
function githubUrl(base: string): string | null {
  const m =
    /^(?:git\+|tarball\+)?(?:https|ssh):\/\/(?:git@)?(?:www\.)?github\.com\/([^/]+)\/([^/]+)/i.exec(
      base,
    );
  return m ? ownerRepoArg(`https://github.com/${m[1]}/${m[2]}`) : null;
}

/** Where a flake reference, or a `-f` file or URL, comes from. */
export function nixSource(word: string): Source {
  // The shell expands these before nix reads the word; `?` starts a flake query.
  if (/[$`*]/.test(word)) return { unverifiable: `nix-source:${display(word)}` };
  const unfragmented = word.split("#")[0];
  const [base, query = ""] = unfragmented.split("?");
  if (base === "" || LOCAL.test(base) || base === "<nixpkgs>") {
    return base === "<nixpkgs>" ? { nixpkgs: word } : { local: true };
  }
  if (NIXPKGS.test(base)) return { nixpkgs: word };
  const repo = githubScheme(base, query) ?? githubUrl(base);
  if (repo) return { ref: `github:${repo}` };
  return { unverifiable: `nix-source:${display(word)}` };
}

/** The installable words of a subcommand, its `--file`/`--expr` source, and flake inputs it names. */
interface Operands {
  installables: string[];
  file?: string;
  expr: boolean;
  inputs: string[];
}

/** What an option tells the gate: the file it reads, an expression, or a flake input it names. */
const OPTION_ROLES: Record<string, (out: Operands, values: readonly string[]) => void> = {
  "--file": (out, v) => (out.file = v[0] ?? ""),
  "-f": (out, v) => (out.file = v[0] ?? ""),
  "--expr": (out) => (out.expr = true),
  "-E": (out) => (out.expr = true),
  "--override-input": (out, v) => out.inputs.push(v[1] ?? ""),
  "--override-flake": (out, v) => out.inputs.push(v[1] ?? ""),
  "--inputs-from": (out, v) => out.inputs.push(v[0] ?? ""),
};

/** The option at `i`: its name, its values, and the index of its last word. */
function optionAt(
  args: readonly string[],
  i: number,
): { flag: string; values: string[]; last: number } {
  const tok = args[i];
  const eq = tok.startsWith("--") ? tok.indexOf("=") : -1;
  if (eq > 0) return { flag: tok.slice(0, eq), values: [tok.slice(eq + 1)], last: i };
  const arity = VALUE_ARITY.get(tok) ?? 0;
  return { flag: tok, values: args.slice(i + 1, i + 1 + arity), last: i + arity };
}

function readOption(args: readonly string[], i: number, out: Operands): number {
  const { flag, values, last } = optionAt(args, i);
  if (Object.hasOwn(OPTION_ROLES, flag)) OPTION_ROLES[flag](out, values);
  return last;
}

function operands(args: readonly string[], count: "many" | "one"): Operands {
  const out: Operands = { installables: [], expr: false, inputs: [] };
  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (tok === "--" || tok === "-c" || tok === "--command" || tok.startsWith("--command=")) break;
    if (tok.startsWith("-")) i = readOption(args, i, out);
    else if (count === "many" || out.installables.length === 0) out.installables.push(tok);
    else break; // `nix run <installable> <args…>`: the rest are the program's
  }
  return out;
}

/** The subcommand after `nix`'s global options, and the words after it. */
function nixVerb(tokens: readonly string[]): { verb: string; args: readonly string[] } | null {
  const out: Operands = { installables: [], expr: false, inputs: [] };
  for (let i = 1; i < tokens.length; i++) {
    if (tokens[i].startsWith("-")) {
      i = readOption(tokens, i, out);
      continue;
    }
    const two = `${tokens[i]} ${tokens[i + 1] ?? ""}`;
    if (Object.hasOwn(VERBS, two)) return { verb: two, args: tokens.slice(i + 2) };
    if (Object.hasOwn(VERBS, tokens[i])) return { verb: tokens[i], args: tokens.slice(i + 1) };
    return null;
  }
  return null;
}

function nixpkgsNote(words: readonly string[], via: string): string {
  return `nixpkgs package, not triaged (kit reads no cooling period or advisories for nixpkgs): ${words.map(display).join(", ")} (via ${via})`;
}

/** Record each source on the probe. `via` names the command in the note. */
function record(sources: readonly string[], via: string, probe: NixProbe): void {
  const nixpkgs: string[] = [];
  for (const word of sources) {
    const source = nixSource(word);
    if ("ref" in source) probe.refs.push(source.ref);
    if ("unverifiable" in source) probe.unverifiable.push(source.unverifiable);
    if ("nixpkgs" in source) nixpkgs.push(source.nixpkgs);
    if ("ref" in source || "unverifiable" in source) probe.isInstall = true;
  }
  if (nixpkgs.length > 0) probe.notes.push(nixpkgsNote(nixpkgs, via));
}

/** The sources an operand list names: the file or expression when one is given, else the installables. */
function sourcesOf(ops: Operands, fallback: string[]): string[] {
  if (ops.file !== undefined) return [ops.file, ...ops.inputs];
  const named = ops.installables.length > 0 ? ops.installables : fallback;
  return [...named, ...ops.inputs];
}

/** `--expr` / `-E` is Nix code kit does not evaluate: refused, whatever else is named. */
function recordExpr(ops: Operands, probe: NixProbe): void {
  if (!ops.expr) return;
  probe.isInstall = true;
  probe.unverifiable.push("nix-source:--expr");
}

/** `nix profile install|add`, `nix run`, `nix shell`, `nix develop`. */
function nixCommand(tokens: readonly string[], probe: NixProbe): boolean {
  const command = nixVerb(tokens);
  if (!command) return false;
  const ops = operands(command.args, VERBS[command.verb]);
  const via = `nix ${command.verb}`;
  recordExpr(ops, probe);
  if (ops.expr) record(ops.inputs, via, probe);
  else record(sourcesOf(ops, command.verb.startsWith("profile") ? [] : ["."]), via, probe);
  return true;
}

/** `nix-env -i`, `-iA`, `--install`: the operation flag, not `-I` or a query. */
function isEnvInstall(tokens: readonly string[]): boolean {
  return tokens.some((t) => t === "--install" || /^-[a-zA-Z]*i[a-zA-Z]*$/.test(t));
}

function envOperands(tokens: readonly string[]): Operands {
  const ops: Operands = { installables: [], expr: false, inputs: [] };
  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i];
    if (/^-[a-zA-Z]*f$/.test(tok)) ops.file = tokens[++i] ?? "";
    else if (/^-[a-zA-Z]*E[a-zA-Z]*$/.test(tok)) ops.expr = true;
    else if (tok.startsWith("-")) i = readOption(tokens, i, ops);
    else ops.installables.push(tok);
  }
  return ops;
}

/**
 * `nix-env -i …`: the `-f` source when one is given (its operands are attribute names). Without
 * one, nix-env reads `~/.nix-defexpr`, the channels (nixpkgs on a usual setup), so a plain name is
 * a nixpkgs package, and a URL or flake reference is read as a source.
 */
function nixEnvCommand(tokens: readonly string[], probe: NixProbe): boolean {
  if (!isEnvInstall(tokens)) return true;
  const ops = envOperands(tokens);
  recordExpr(ops, probe);
  if (ops.expr) return true;
  if (ops.file !== undefined) {
    record([ops.file], "nix-env -i", probe);
    return true;
  }
  record(
    ops.installables.filter((w) => /[:/]/.test(w)),
    "nix-env -i",
    probe,
  );
  const plain = ops.installables.filter((w) => !/[:/]/.test(w));
  if (plain.length > 0) probe.notes.push(nixpkgsNote(plain, "nix-env -i"));
  return true;
}

/**
 * Record a Nix segment on `probe`. `tokens` are the segment's words, de-quoted, with the binary's
 * base name first. Returns true when the segment was a Nix install or run. `env` (the words before
 * the command) is not read: `NIX_CONFIG` can change nix settings that kit does not read.
 */
export function nixInstall(
  tokens: readonly string[],
  probe: NixProbe,
  env: readonly string[] = [],
): boolean {
  if (tokens[0] === "nix") return nixCommand(tokens, probe);
  if (tokens[0] === "nix-env") return nixEnvCommand(tokens, probe);
  return false;
}

/**
 * `nix shell … -c <cmd> <args…>`: the command it runs, quoted for the gate's splitter, or
 * undefined. (`--command` is read by install-gate-launcher-argv.ts for every program.)
 */
export function nixShellCommand(tokens: readonly string[]): string | undefined {
  if (tokens[0] !== "nix" || nixVerb(tokens)?.verb !== "shell") return undefined;
  const at = tokens.indexOf("-c");
  if (at < 0 || at === tokens.length - 1) return undefined;
  return tokens
    .slice(at + 1)
    .map((w) => `'${w.replace(/'/g, `'\\''`)}'`)
    .join(" ");
}
