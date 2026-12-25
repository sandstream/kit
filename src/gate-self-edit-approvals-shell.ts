/**
 * The shell side of `gate-self-edit-approvals.ts`: which commands change, move or delete a file
 * that decides who must approve a pull request.
 *
 * Read with `readCommand`, so a literal `cd`, wrappers (`sudo`, `env`, …), shells that run their
 * text (`sh -c`, `eval`, `<<<`, `cmd /c`, `powershell -Command`) and `$(…)` are followed. Refused:
 *   - a redirect, `tee`, `sed -i`, `perl -i`, `yq -i`, `truncate`, `Set-Content`, … onto the file;
 *   - `rm`, `mv`, `cp`, `ln`, `install`, `rsync`, `dd of=`, `curl -o`, `sort -o`, `wget -O`: by the
 *     path they write, delete or move, so copying the file out (a read) passes. A directory that
 *     directly holds the file (`rm -r .claude`) counts;
 *   - `git rm`, `git mv`, and `git checkout` or `git restore` of the file from another ref. From
 *     HEAD, the index or the default branch they undo a change, and pass;
 *   - `find … -delete` or `-exec rm`, and `… | xargs rm`, that name the file;
 *   - inline interpreter code (`python3 -c`, `node -e`, a script on stdin) that holds the path as a
 *     string literal and calls something that writes, and a patch on stdin that names the file.
 * Not seen: a script file run later, a patch file, a path built at run time (`$F`, string joins),
 * `git merge` or `git checkout <branch>` that brings a change along, an archive unpacked over it.
 */
import { existsSync, readdirSync } from "node:fs";
import { posix } from "node:path";

import {
  APPROVAL_NAMES,
  approvalFileIn,
  approvalRefusal,
  isApprovalFile,
  located,
} from "./gate-self-edit-approvals.js";
import { splitHeredocs } from "./install-gate-heredoc.js";
import { linkSpellings } from "./gate-self-edit-alias.js";
import { bin } from "./install-gate-hooks.js";
import { segmentWords } from "./install-gate-irreversible.js";
import { writtenTargets } from "./install-gate-tamper-linux.js";
import { readCommand, type Tamper } from "./install-gate-tamper.js";
import { shellPipelines } from "./install-gate-words.js";

const setOf = (names: string): ReadonlySet<string> => new Set(names.split(" "));

/** Commands whose every operand is deleted or written. */
const CHANGES_OPERANDS = setOf(
  "rm rmdir unlink shred del erase rd ri remove-item truncate tee sponge touch ed ex patch " +
    "set-content add-content clear-content out-file new-item sc ac clc ni",
);
const MOVES = setOf("mv move ren rename mi move-item rename-item rni");
const COPIES = setOf("cp copy cpi copy-item install ln rsync");
/** Editors that write their operands only with an in-place option. */
const EDITS_IN_PLACE = setOf("sed gsed perl ruby awk gawk yq");
const IN_PLACE = /^(?:-[a-zA-Z0-9]*i|--in-place|--inplace)/;
const OUTPUT_OPTION = setOf("curl wget sort dd");
const INTERPRETERS = /^(?:python[\d.]*|node|nodejs|deno|bun|perl|ruby|php)$/;
const HEADS = new Set([
  ...CHANGES_OPERANDS,
  ...MOVES,
  ...COPIES,
  ...EDITS_IN_PLACE,
  ...OUTPUT_OPTION,
  ...setOf("git find python python3 node nodejs deno bun php"),
]);

const operands = (args: readonly string[]): string[] =>
  args.filter((a) => !a.startsWith("-") && !/^\d*[<>]/.test(a));

const quoteRegex = (text: string): string => text.replace(/[.+^$()|\\[\]{}]/g, "\\$&");

/** A last path segment with `*`, `?` or `{a,b}` as a test on file names; null for a plain one. */
function globTest(name: string): RegExp | null {
  if (!/[*?{]/.test(name)) return null;
  // Past six wildcards the match is not worth its backtracking: any name counts.
  if ((name.match(/[*?]+/g) ?? []).length > 6) return /^/;
  const source = name
    .split(/(\*+|\?|\{[^{}]*\}?)/)
    .map((part) => {
      if (part.startsWith("*")) return ".*";
      if (part === "?") return ".";
      if (!part.startsWith("{")) return quoteRegex(part);
      const choices = part.replace(/[{}]/g, "").split(",");
      // A choice can hold wildcards of its own: `{Cargo.toml,*.rs}`.
      const choice = (c: string) => quoteRegex(c).replace(/\*+/g, ".*").replace(/\?/g, ".");
      return `(?:${choices.map(choice).join("|")})`;
    })
    .join("");
  return new RegExp(`^${source}$`, "i");
}

const shownCwd = (word: string): string =>
  word.replace(/^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|\$\{?CLAUDE_PROJECT_DIR\}?)\//, "./");

/**
 * The protected file `word` names, directly or through a glob over files that exist, or null. Where
 * the directory is unknown (`cd $DIR && rm -f out/*`) a glob counts only when it spells a name.
 */
function named(word: string, cwd: string | null): string | null {
  const path = shownCwd(word);
  const glob = globTest(posix.basename(path));
  if (!glob) return isApprovalFile(path, cwd) ? word : null;
  if (cwd === null && !/approvals|codeowners|classifiers/i.test(path)) return null;
  const dir = posix.dirname(path);
  const hit = APPROVAL_NAMES.filter((n) => glob.test(n))
    .map((n) => posix.join(dir, n))
    .find((p) => isApprovalFile(p, cwd) && (cwd === null || existsSync(located(p, cwd))));
  return hit ?? null;
}

const removed = (word: string, cwd: string | null): string | null =>
  named(word, cwd) ?? approvalFileIn(shownCwd(word), cwd);

const protectedEntries = (dir: string): string[] => {
  try {
    return readdirSync(dir).filter((e) => APPROVAL_NAMES.includes(e));
  } catch {
    return [];
  }
};

/** The names a copied operand puts in a destination directory: its own, or its entries' names. */
function copiedNames(source: string, cwd: string | null): string[] {
  const base = posix.basename(source);
  const glob = globTest(base);
  if (cwd === null) return glob ? [] : [base];
  if (glob)
    return protectedEntries(located(posix.dirname(source), cwd)).filter((e) => glob.test(e));
  const entries = protectedEntries(located(source, cwd));
  return [base, ...entries, ...entries.map((e) => `${base}/${e}`)];
}

/** The protected file a copy or move lands on, or null. */
function landsOn(args: readonly string[], cwd: string | null): string | null {
  const ops = operands(args);
  const t = args.findIndex((a) => a === "-t");
  const option = args.find((a) => a.startsWith("--target-directory="))?.split("=")[1];
  const dirs = [option, t >= 0 ? args[t + 1] : undefined, ops.at(-1)].filter(
    (d) => d !== undefined,
  );
  for (const dest of dirs) {
    const inside = ops
      .filter((o) => o !== dest)
      .flatMap((o) => copiedNames(o, cwd).map((name) => posix.join(dest, name)));
    const hit = [dest, ...inside].find((p) => named(p, cwd));
    if (hit) return hit;
  }
  return null;
}

const movedFile = (args: readonly string[], cwd: string | null): string | null =>
  first(operands(args), (w) => removed(w, cwd)) ?? landsOn(args, cwd);

/** The value of `-o f`, `-O f`, `-of`, `--output=f`, `of=f`. */
function outputFiles(args: readonly string[]): string[] {
  return args.flatMap((a, i) => {
    const joined = /^(?:of|--output|--output-document)=(.+)$|^-[oO](.+)$/.exec(a);
    if (joined) return [joined[1] ?? joined[2]!];
    return /^(?:-[oO]|--output|--output-document)$/.test(a) ? args.slice(i + 1, i + 2) : [];
  });
}

/** Refs whose copy of the file is the reviewed one: taking it back undoes a change. */
const REVIEWED_REF = /^(?:HEAD|@|(?:(?:origin|upstream)\/)?(?:main|master|HEAD))$/;

/** A git command's subcommand and arguments, and the directory `-C` moves it to. */
function gitParts(
  words: readonly string[],
  cwd: string | null,
): { sub: string; args: string[]; at: string | null } {
  let i = 1;
  let at = cwd;
  for (; words[i]?.startsWith("-"); i++) {
    if (words[i] === "-C") at = at === null ? null : located(words[i + 1] ?? ".", at);
    if (words[i] === "-C" || words[i] === "-c") i++;
  }
  return { sub: words[i] ?? "", args: words.slice(i + 1), at };
}

function gitChange(words: readonly string[], cwd: string | null): string | null {
  const { sub, args, at } = gitParts(words, cwd);
  if (sub === "rm") return first(operands(args), (w) => removed(w, at));
  if (sub === "mv") return movedFile(args, at);
  if (sub !== "checkout" && sub !== "restore") return null;
  const ref = foreignRef(sub, args);
  return ref ? first(operands(args), (w) => (w === ref ? null : named(w, at))) : null;
}

/** The ref a `checkout <ref> -- f` or `restore --source <ref> f` reads, unless it is a reviewed one. */
function foreignRef(sub: string, args: readonly string[]): string | null {
  const s = args.findIndex((a) => a === "-s" || a === "--source");
  const source = args.find((a) => a.startsWith("--source="))?.slice("--source=".length);
  const ref = sub === "restore" ? (source ?? (s >= 0 ? args[s + 1] : undefined)) : args[0];
  if (!ref || ref.startsWith("-") || REVIEWED_REF.test(ref)) return null;
  return sub === "restore" || args.length > 1 ? ref : null;
}

function first(words: readonly string[], find: (word: string) => string | null): string | null {
  for (const word of words) {
    const hit = find(word);
    if (hit) return hit;
  }
  return null;
}

const NAME_IN_TEXT =
  /(?:[^\s'"`=]*\/)?(?:\.claude[\\/]+(?:approvals\.ya?ml|classifiers)|CODEOWNERS)(?![\w-])/i;

const deletes = (word: string): boolean => {
  const head = bin(word);
  return CHANGES_OPERANDS.has(head) || MOVES.has(head) || EDITS_IN_PLACE.has(head);
};

function findChange(args: readonly string[], cwd: string | null): string | null {
  const exec = args.findIndex((a) => /^-(?:exec|execdir|ok|okdir)$/.test(a));
  if (!args.includes("-delete") && !(exec >= 0 && deletes(args[exec + 1] ?? ""))) return null;
  const terms = exec >= 0 ? args.slice(0, exec) : args;
  return (
    terms.find((a) => /approvals[^/]*$|classifiers|codeowners/i.test(a) && !/\s/.test(a)) ??
    first(operands(terms), (w) => approvalFileIn(w, cwd))
  );
}

const WRITES =
  /\bopen\b[^\n]*['"](?:[wax]b?\+?|r\+|\+?>>?)['"]|write_?(?:text|bytes|file)|append_?file|create_?write_?stream|file_put_contents|file\.write|\bunlink|\brm(?:Sync|tree)?\s*\(|os\.re(?:move|name|place)|\.rename|rename_?sync|shutil\.|copy_?file|truncate/i;

/** The protected file inline code holds as a whole string literal, when that code also writes. */
function codeChange(code: string, cwd: string | null): string | null {
  if (!NAME_IN_TEXT.test(code) || !WRITES.test(code)) return null;
  const literals = [...code.matchAll(/(['"])([^'"`\s]{1,400})\1/g)].map((m) => m[2]!);
  return first(literals, (w) =>
    NAME_IN_TEXT.test(w) ? named(w.replace(/^.*\$\{[^}]*\}/, ""), cwd) : null,
  );
}

function operandChange(head: string, args: readonly string[], cwd: string | null): string | null {
  if (CHANGES_OPERANDS.has(head)) return first(operands(args), (w) => removed(w, cwd));
  if (MOVES.has(head)) return movedFile(args, cwd);
  // A link is a second name to write through, so its source counts as well.
  const source = head === "ln" ? first(operands(args), (w) => named(w, cwd)) : null;
  if (COPIES.has(head)) return source ?? landsOn(args, cwd);
  if (EDITS_IN_PLACE.has(head) && args.some((a) => IN_PLACE.test(a))) {
    return first(operands(args), (w) => named(w, cwd));
  }
  return null;
}

/** Redirect targets and a copier's destination; `echo x>f` glues the operator to a word. */
function redirectedFile(words: readonly string[], cwd: string | null): string | null {
  const glued = words
    .filter((w) => /^[^\s>]+>+[^\s>&]+$/.test(w))
    .map((w) => w.replace(/^.*>/, ""));
  return first([...writtenTargets(words), ...glued], (w) => named(w, cwd));
}

/** The protected file one command's words change (wrappers already removed), or null. */
function changedFile(words: readonly string[], cwd: string | null): string | null {
  const head = bin(words[0] ?? "");
  const args = words.slice(1);
  const direct = redirectedFile(words, cwd) ?? operandChange(head, args, cwd);
  if (direct) return direct;
  if (head === "git") return gitChange(words, cwd);
  if (head === "find") return findChange(args, cwd);
  if (OUTPUT_OPTION.has(head)) return first(outputFiles(args), (w) => named(w, cwd));
  return INTERPRETERS.test(head) ? first(args, (a) => codeChange(a, cwd)) : null;
}

const READER = {
  find(words: string[], cwd: string | null): Tamper | null {
    const file = changedFile(words, cwd);
    return file ? { kind: "approval file", named: file } : null;
  },
  heads: HEADS,
};

/** `git ls-files | grep CODEOWNERS | xargs rm`: the names reach the command on stdin. */
function xargsChange(command: string): string | null {
  for (const stages of shellPipelines(command)) {
    const at = stages.findIndex((s) => {
      const words = segmentWords(s);
      return bin(words[0] ?? "") === "xargs" && words.some(deletes);
    });
    const name = at > 0 ? NAME_IN_TEXT.exec(stages.slice(0, at).join("|")) : null;
    if (name) return name[0];
  }
  return null;
}

const PATCH_HEADER =
  /^(?:\+\+\+|---|rename (?:from|to)|\*\*\* (?:Update|Add|Delete) File:|\*\*\* Move to:)[ \t]+(?:[ab]\/)?(\S+)/gm;

/** Each here-document of a command: the words of the command that reads it, and its body. */
function heredocBodies(command: string): Array<{ words: string[]; body: string }> {
  const lines = command.split("\n");
  const out: Array<{ words: string[]; body: string }> = [];
  for (let i = 0; i < lines.length; i++) {
    const delimiter = /<<-?\s*(["']?)\\?([A-Za-z_]\w*)\1/.exec(lines[i]!)?.[2];
    if (!delimiter) continue;
    const end = lines.findIndex((line, j) => j > i && line.trim() === delimiter);
    if (end < 0) continue;
    const reader = shellPipelines(lines[i]!)
      .flat()
      .find((stage) => stage.includes("<<"));
    out.push({ words: segmentWords(reader ?? ""), body: lines.slice(i + 1, end).join("\n") });
    i = end;
  }
  return out;
}

const appliesPatch = (words: readonly string[]): boolean =>
  /^(?:patch|apply_patch)$/.test(bin(words[0] ?? "")) ||
  (words[0] === "git" && words.some((w) => w === "apply" || w === "am"));

/** Whether an interpreter reads its program from stdin: no script file and no module among its words. */
const runsStdin = (words: readonly string[]): boolean =>
  INTERPRETERS.test(bin(words[0] ?? "")) &&
  operands(words.slice(1)).every((a) => !/\.\w+$/.test(a)) &&
  !words.includes("-m");

/** A patch or a script given on stdin by a here-document: `git apply <<E`, `python3 - <<E`. */
function stdinChange(command: string, cwd: string): string | null {
  if (!command.includes("<<") || !NAME_IN_TEXT.test(command)) return null;
  for (const { words, body } of heredocBodies(command)) {
    const hit = appliesPatch(words)
      ? first(
          [...body.matchAll(PATCH_HEADER)].map((m) => m[1]!),
          (w) => named(w, cwd),
        )
      : runsStdin(words) && codeChange(body, cwd);
    if (hit) return hit;
  }
  return null;
}

/** `>|` as `>`, and the repository root as one word, so splitting on `|` and spaces keeps a path whole. */
const plainSpelling = (command: string): string =>
  command
    .replace(/>\|/g, ">")
    .replace(/\$\(git rev-parse --show-toplevel\)|`git rev-parse --show-toplevel`/g, "$ROOT");

/** Why a shell command is refused because it changes a file that decides who must approve, or null. */
export const approvalCommandRefusal = (command: string, cwd: string): string | null =>
  first(linkSpellings(command), (spelled) => refusalOf(spelled, cwd));

function refusalOf(command: string, cwd: string): string | null {
  const heredocs = splitHeredocs(plainSpelling(command));
  const at = cwd.replace(/\\/g, "/");
  const texts = [heredocs.command, ...heredocs.expansions];
  // PowerShell and cmd write `.claude\approvals.yml`, which a POSIX reading unescapes away.
  const windows = texts.filter((t) => /\\[\w.]/.test(t)).map((t) => t.replace(/\\(?=[\w.])/g, "/"));
  for (const text of [...texts, ...windows]) {
    const file = readCommand(text, READER, at)?.named ?? xargsChange(text);
    if (file) return approvalRefusal("command", file);
  }
  const stdin = stdinChange(command, at);
  return stdin ? approvalRefusal("command", stdin) : null;
}
