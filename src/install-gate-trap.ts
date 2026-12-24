/**
 * The command a `trap` runs. `trap 'git push --force' EXIT` runs the push when the shell ends, and
 * the text stood in quotes, so no check read it. It is handed to every check beside the command,
 * as a here-string's or a variable's text is (`splitHeredocs`). Pure.
 */
import { quotedCommandBodies } from "./install-gate-quoted.js";
import { substitutionBodies } from "./install-gate-substitutions.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

/** `trap CMD SIGNAL…`; `trap - EXIT`, `trap -p` and `trap '' INT` run nothing. */
function trapped(segment: string): string[] {
  const words = shellWords(segment).map(shellWordValue);
  const at = words.findIndex((w) => !/^(?:\w+=.*|builtin|command)$/s.test(w));
  if (words[at] !== "trap") return [];
  const args = words.slice(words[at + 1] === "--" ? at + 2 : at + 1);
  return args.length > 1 && args[0] && !args[0].startsWith("-") ? [args[0]] : [];
}

/** Each command text a `trap` in `text` runs, also in its substitutions and quoted commands. */
export function trapPrograms(text: string): string[] {
  if (!/\btrap\b/.test(text)) return [];
  const texts = [text, ...substitutionBodies(text), ...quotedCommandBodies(text)];
  return texts.flatMap(shellSegments).flatMap(trapped);
}
