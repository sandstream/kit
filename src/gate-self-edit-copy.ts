/**
 * A `cp` that takes a guarded file out and writes none: `cp ~/.claude/settings.json /tmp/before.json`.
 *
 * The guards refuse `cp` in any segment that names a guarded file, so a backup or a comparison of the
 * settings was refused although `cat` of the same file passes. Such a copy only reads when everything
 * here holds, and anything else stays refused:
 *   - `cp` itself, with no option but `-f`, `-i`, `-n`, `-p`, `-u`, `-v`: `--parents` rebuilds the
 *     folder, `-l` and `-s` make a link that writes through, `-r` merges folders, `-t` moves the target;
 *   - plain words only: a variable, a glob, `&` or a redirection can hide another target;
 *   - an absolute target without `..`, since a `cd` before it moves a relative one;
 *   - neither the target nor a source's name inside it is guarded, nor is it in an agent's folder.
 *
 * Read as text. Pure.
 */
import { posix } from "node:path";
import { unwrappedWords } from "./gate-self-edit-folder.js";
import { withoutBlockWords } from "./install-gate-block-words.js";

const PLAIN = /^[\w \t./~@%+=:,"'-]+$/;
const ABSOLUTE = /^(?:~?\/|[A-Za-z]:\/)/;
const CLIMBS = /(?:^|\/)\.\.(?:\/|$)/;
/** Folders whose files decide what an agent or kit does. */
const AGENT_FOLDER = /\.(?:claude|codex|kit)(?![\w-])|claude-?code|\/codex(?![\w-])/i;

/** Whether `segment` only copies out what it names; `guarded` says whether a path is a guarded one. */
export function copiesOut(segment: string, guarded: (path: string) => boolean): boolean {
  const text = withoutBlockWords(segment)
    .replace(/\s2>(?:\/dev\/null|&1)(?=\s|$)/g, "")
    .replace(/(^|[\s"])\$HOME\//g, "$1~/");
  if (!PLAIN.test(text)) return false;
  const [command = "", ...args] = unwrappedWords(text) ?? [];
  const options = args.filter((a) => a.startsWith("-"));
  if (posix.basename(command) !== "cp" || !options.every((o) => /^-[finpuv]+$/.test(o))) {
    return false;
  }
  const paths = args.filter((a) => !a.startsWith("-"));
  const target = paths.pop() ?? "";
  if (paths.length === 0 || !ABSOLUTE.test(target) || CLIMBS.test(target)) return false;
  const written = [target, ...paths.map((from) => posix.join(target, posix.basename(from)))];
  return !written.some((path) => AGENT_FOLDER.test(path) || guarded(path));
}
