/**
 * Invisible characters in the files an agent reads as instructions.
 *
 * A zero-width space, a bidirectional override or a tag character in `CLAUDE.md` or `AGENTS.md` is
 * text the model reads and a person reviewing the file does not see. `gate-env` let an agent write
 * one (kit-research `decision-sweep-2026-12-21`, B345), and only `kit triage instructions`, which
 * someone has to run, named it afterwards.
 *
 * What counts is what `findInjection` already calls hidden: a joiner inside an ordinary emoji or in
 * a script that spells words with it is not, and neither is a byte order mark that opens the file.
 */
import { resolve } from "node:path";
import { isInstructionFile } from "./instruction-scan-files.js";
import { findInjection } from "./memory/injection.js";

export interface InvisibleLine {
  line: number;
  /** The code points on the line, such as `U+200B`, each once. */
  codes: string[];
}

const HIDDEN_LABELS = new Set(["zero-width-char", "bidi-control", "hidden-format-char"]);
const INVISIBLE = /\p{Cf}|\p{Variation_Selector}/gu;

const codeOf = (ch: string): string =>
  `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`;

/** The lines of `text` that hold a hidden character. Pure. */
export function invisibleLines(text: string): InvisibleLine[] {
  if (text.search(INVISIBLE) === -1) return [];
  return text
    .replace(/^\u{FEFF}/u, "")
    .split("\n")
    .flatMap((content, i) => {
      if (content.search(INVISIBLE) === -1) return [];
      if (!findInjection(content).some((f) => HIDDEN_LABELS.has(f.label))) return [];
      return [{ line: i + 1, codes: [...new Set(content.match(INVISIBLE)!.map(codeOf))] }];
    });
}

/** Why a Write/Edit is refused because it puts a hidden character in an instruction file, or null. */
export function invisibleRuleWriteRefusal(
  filePath: string,
  text: string,
  cwd: string,
): string | null {
  if (!isInstructionFile(resolve(cwd, filePath))) return null;
  const codes = [...new Set(invisibleLines(text).flatMap((l) => l.codes))];
  if (codes.length === 0) return null;
  return `the text holds invisible characters (${codes.slice(0, 5).join(", ")}) and ${filePath} is a file agents read as instructions, where a person reviewing it cannot see them; write it without them`;
}
