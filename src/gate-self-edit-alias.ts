/**
 * The other names of a file `gate-self-edit` protects (kit-research `smenos-vs-kit`). The gate knew
 * each file by its path, so a Write to `notes.json`, a symbolic or hard link to
 * `.claude/settings.json`, could take kit's hooks out. It needs no attacker: a settings file kept in
 * a dotfiles repository and linked into `~/.claude` has two names from the start.
 *
 * A name counts as the protected file when both resolve to one path, or are one file by device and
 * inode (a hard link). `ln A B` earlier in the same command counts too: B does not exist yet when
 * the gate reads the command. Not seen: a name reached through `cd`, a variable other than `$PWD`
 * and `$HOME`, or a link made by an interpreter in the same command.
 */
import { realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

import { segmentWords } from "./install-gate-irreversible.js";
import { shellPipelines } from "./install-gate-words.js";
import { identityOf, sameIdentity } from "./utils/same-file.js";

/** A protected file or folder, and how a shell command spells it for the gate's name patterns. */
export interface Protected {
  path: string;
  name: string;
  folder?: boolean;
}

const fold = (path: string): string =>
  process.platform === "win32" || process.platform === "darwin" ? path.toLowerCase() : path;

export const sameTarget = (a: string, b: string): boolean => fold(a) === fold(b);

/** `path` with its links resolved; a file that does not exist yet keeps its last name. */
function realPath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    try {
      return join(realpathSync(dirname(path)), basename(path));
    } catch {
      return path;
    }
  }
}

/** `identityOf`, with a path that may not be read as unknown. */
export function identity(path: string): ReturnType<typeof identityOf> {
  try {
    return identityOf(path);
  } catch {
    return undefined;
  }
}

type Known = Protected & { real: string; id: ReturnType<typeof identityOf> };

/** Each protected entry with where it resolves to, looked up once per command. */
const known = (files: readonly Protected[]): Known[] =>
  files.map((f) => ({ ...f, real: realPath(f.path), id: identity(f.path) }));

/** The protected entry `abs` is another name for, with the path inside it for a folder; or null. */
function aliased(abs: string, files: readonly Known[]): Protected | null {
  if (files.some((f) => sameTarget(f.path, abs))) return null;
  const real = realPath(abs);
  const id = identity(abs);
  for (const f of files) {
    if (!f.folder) {
      if (sameTarget(f.real, real) || sameIdentity(id, f.id)) return f;
    } else if (fold(real).startsWith(fold(f.real) + sep)) {
      const rest = relative(f.real, real);
      return { path: join(f.path, rest), name: `${f.name}/${rest.replace(/\\/g, "/")}` };
    }
  }
  return null;
}

/** The protected path `abs` is another name for, else `abs` itself. */
export const protectedPath = (abs: string, files: readonly Protected[]): string =>
  aliased(abs, known(files))?.path ?? abs;

/** `B` to `A` for each `ln A B` in a command. */
function linksMade(command: string): Array<{ from: string; to: string }> {
  if (!/\bln\s/.test(command)) return [];
  return shellPipelines(command)
    .flat()
    .flatMap((stage) => {
      const words = segmentWords(stage);
      if (basename(words[0] ?? "") !== "ln") return [];
      const [from, to] = words.slice(1).filter((w) => !w.startsWith("-"));
      return from && to ? [{ from, to }] : [];
    });
}

const PATH_WORD = /[^\s"'`|;&<>()=]+/g;

/**
 * The command as typed, and when it makes links also with each new name replaced by what it links
 * to. Both are read: the second one hides what the `ln` itself lands on.
 */
export function linkSpellings(command: string): string[] {
  const links = linksMade(command);
  if (links.length === 0) return [command];
  const followed = command.replace(PATH_WORD, (word) => {
    const link = links.find((l) => word === l.to || word.startsWith(`${l.to}/`));
    return link ? link.from + word.slice(link.to.length) : word;
  });
  return [command, followed];
}

/** A command with every other name of a protected file replaced by the name the gate knows. */
export function withProtectedNames(
  command: string,
  files: readonly Protected[],
  at: { cwd: string; home: string },
): string {
  const targets = known(files);
  const seen = new Map<string, string>();
  const rename = (word: string): string => {
    const abs = resolve(
      at.cwd,
      word
        .replace(/^(?:~|\$HOME|\$\{HOME\})(?=[\\/])/, () => at.home)
        .replace(/^(?:\$PWD|\$\{PWD\})(?=[\\/])/, () => at.cwd),
    );
    return aliased(abs, targets)?.name ?? word;
  };
  return command.replace(PATH_WORD, (word) => {
    if (!seen.has(word)) seen.set(word, rename(word));
    return seen.get(word)!;
  });
}
