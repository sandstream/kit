/**
 * What a command changes on disk before a later command runs a script.
 *
 * kit reads a script when the command is still pending. `curl -o x.sh … && bash x.sh`,
 * `sed -i … x.sh; ./x.sh` and `git pull && ./x.sh` run a file whose text differs from the one kit
 * would read, so the reader needs to know. Text the command itself holds is the exception: a
 * here-document, `echo` or `printf` written to the file, and more of the same added with `>>`.
 *
 * Read: redirections, the commands below that write a file they name, and the commands that
 * rewrite a tree (`git checkout`, `tar x`, `unzip`, `rsync`, …). Declared limit: any other program
 * may write any file (`node gen.js && bash out.sh`); a script that exists already is then read as it
 * is now, and one that does not exist yet is refused.
 *
 * Read without execution. Pure.
 */
import { basename, join } from "node:path";
import { bin } from "./install-gate-hooks.js";
import { shellWordValue } from "./install-gate-words.js";

export interface FileChange {
  /** The absolute path, or null when any file may have changed. */
  path: string | null;
  /** What changed it, for the message. */
  by: string;
  /** The file's new text when the command itself holds it. */
  body: string | null;
  /** With no known `body`: what the command added to the end of the file as it was. */
  added?: string;
}

const GIT_TREE = new Set(
  "am apply checkout cherry-pick clone merge pull rebase reset restore revert stash switch".split(
    " ",
  ),
);
/** Commands that write each file they name. */
const WRITERS = new Set(["tee", "truncate", "dd", "patch", "ed", "touch"]);
/** Commands whose last operand is where they write. */
const PLACERS = new Set(["cp", "mv", "ln", "install", "rsync", "scp"]);
const DOWNLOADS = new Set(["curl", "wget"]);

/** `git [-C dir] <verb>`: the verb. */
function gitVerb(args: string[]): string {
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-")) i += /^-[Cc]$/.test(args[i]!) ? 2 : 1;
  return args[i] ?? "";
}

/** A command that can rewrite files it does not name, or null. */
function treeChange(name: string, args: string[]): string | null {
  if (name === "git") return GIT_TREE.has(gitVerb(args)) ? `git ${gitVerb(args)}` : null;
  if (name === "tar" || name === "bsdtar")
    return /^-?[A-Za-z]*x/.test(args[0] ?? "") || args.includes("--extract") ? `${name} x` : null;
  if (name === "unzip" || name === "7z") return name;
  if (name === "patch") return name;
  if (name === "gh")
    return /^(?:pr checkout|repo clone|release download|run download)$/.test(
      args.slice(0, 2).join(" "),
    )
      ? `gh ${args[0]} ${args[1]}`
      : null;
  return null;
}

/** The raw words a command writes to, by the shape of the command. */
function writtenWords(name: string, args: string[]): string[] {
  const operands = args.filter((a) => !a.startsWith("-"));
  if (WRITERS.has(name)) return operands.map((a) => a.replace(/^of=/, ""));
  if (
    (name === "sed" || name === "perl") &&
    args.some((a) => /^-[A-Za-z]*i/.test(a) || a.startsWith("--in-place"))
  )
    return operands;
  if (!DOWNLOADS.has(name)) return [];
  const at = args.findIndex((a) => /^(?:-[A-Za-z]*[oO]|--output|--output-document)$/.test(a));
  if (at >= 0 && args[at + 1]) return [args[at + 1]!];
  // `curl -O <url>`, `wget <url>`: the file takes the URL's last part.
  const named = name === "wget" || args.some((a) => /^-[A-Za-z]*O|^--remote-name/.test(a));
  return named ? operands.map((a) => basename(shellWordValue(a).replace(/[?#].*$/, ""))) : [];
}

/**
 * The changes one command makes. `argv` and `outputs` (its redirections) are raw words, `at`
 * resolves one to the paths it can name, and `body` is the text it writes, if the command holds it.
 */
export function fileChanges(
  argv: string[],
  outputs: string[],
  at: (word: string) => (string | null)[],
  body: string | null,
): FileChange[] {
  const name = bin(shellWordValue(argv[0] ?? ""));
  const args = argv.slice(1);
  const out: FileChange[] = [];
  const add = (paths: (string | null)[], text: string | null = null) => {
    // A path kit cannot expand is not taken to be the script: `> "$LOG"` would then refuse them all.
    for (const path of paths)
      if (path !== null && path !== "/dev/null") out.push({ path, by: name || ">", body: text });
  };
  const tree = treeChange(name, args.map(shellWordValue));
  if (tree) out.push({ path: null, by: tree, body: null });
  const held = name === "echo" || name === "printf" || (name === "cat" && args.length === 0);
  const whole = held && outputs.length === 1 ? body : null;
  for (const word of outputs) add(at(word), whole);
  for (const word of writtenWords(name, args)) add(at(word));
  if (PLACERS.has(name)) {
    const operands = args.filter((a) => !a.startsWith("-"));
    const dest = at(operands[operands.length - 1] ?? "");
    add(dest);
    for (const from of operands.slice(0, -1).map((o) => basename(shellWordValue(o))))
      add(dest.map((d) => (d === null ? null : join(d, from))));
  }
  return out;
}
