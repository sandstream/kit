/**
 * Command strings a shell, `eval`, `xargs`, a here-string or a package runner takes as a quoted
 * argument (`sh -c '…'`, `eval "…"`, `bash <<< '…'`, `npm exec -c '…'`), each read to its closing
 * quote, and the command a runner passes to a package manager (`npx npm i x`).
 *
 * The one pattern that read a quoted body stopped at 2,000 characters and then matched nothing, so
 * the gate passed the command. Raising that number would make it rescan to the end of the text from
 * every quote in a run of `\'`. Here a carrier is found first and its body is then read once. A
 * carrier's quote always follows whitespace, `$` or the operator, never a backslash, so it also
 * ends any earlier body in the same quotes: the bodies do not overlap and the scan stays linear.
 * Pure.
 */
import { NestedBudget } from "./install-gate-nested-budget.js";
import { wordValueAt } from "./install-gate-words.js";

/** The closing quote of the body that opens at `open`, past every `\` escape, or -1. */
function closingQuote(text: string, open: number): number {
  const quote = text[open]!;
  for (let i = open + 1; i < text.length; i++) {
    if (text[i] === "\\") i++;
    else if (text[i] === quote) return i;
  }
  return -1;
}

/** Reads the quoted bodies of one command text. */
class QuotedReader {
  readonly out: string[] = [];
  private readonly budget = new NestedBudget();

  constructor(private readonly text: string) {}

  /**
   * The body that opens at `open`, and where to read on. A double-quoted body is unescaped
   * (`\"`→`"`) so an install behind escaped quotes can be read; a single-quoted one keeps its
   * backslashes, as in the shell. The body can end before the shell word does (`'a '\''npm i x'\'''`,
   * the POSIX single-quote escape), so the whole word's value is read too. A body without a closing
   * quote runs to the end of the text.
   */
  body(open: number): { next: number; closed: boolean } {
    const close = closingQuote(this.text, open);
    const raw = this.text.slice(open + 1, close < 0 ? undefined : close);
    const body = this.text[open] === '"' ? raw.replace(/\\([\s\S])/g, "$1") : raw;
    const word = wordValueAt(this.text, open);
    this.budget.spend(raw.length + word.length);
    this.out.push(body);
    if (word !== body) this.out.push(word);
    return { next: close < 0 ? open + 1 : close + 1, closed: close >= 0 };
  }

  /** Bodies right after `carrier`, a global pattern whose match ends with the opening quote. */
  after(carrier: RegExp): void {
    carrier.lastIndex = 0;
    for (let m = carrier.exec(this.text); m; m = carrier.exec(this.text)) {
      carrier.lastIndex = this.body(m.index + m[0].length - 1).next;
    }
  }

  /**
   * Bodies after the first `flag` that follows each `head`, with other words between them. Both
   * patterns only move forward, so the text is searched once for each.
   */
  afterFlag(head: (from: number) => number, flag: RegExp, sameLine: boolean): void {
    let from = head(0);
    let hit = this.find(flag, from);
    while (from >= 0 && hit) {
      if (hit.index < from) {
        hit = this.find(flag, from);
        continue;
      }
      const line = sameLine ? this.text.indexOf("\n", from) : -1;
      if (line >= 0 && line < hit.index) {
        from = head(line);
        continue;
      }
      const { next, closed } = this.body(hit.index + hit[0].length - 1);
      if (closed) from = head(next);
      hit = this.find(flag, next);
    }
  }

  private find(pattern: RegExp, from: number): RegExpExecArray | null {
    if (from < 0) return null;
    pattern.lastIndex = from;
    return pattern.exec(this.text);
  }
}

/** The end of the first shell name at or after `from` that starts a word or ends its path. */
function shellNameEnd(text: string, from: number): number {
  const name = /(?<=^|[\s/])(?:sh|bash|zsh|dash|ksh|ash|fish)(?=\s)/g;
  name.lastIndex = from;
  return name.exec(text) ? name.lastIndex : -1;
}

/**
 * The end of each `npm|pnpm|yarn|bun exec|dlx|x`, in order. `@version` is allowed on the manager
 * (corepack's `pnpm@9 exec`); it runs to the next whitespace, which is looked up once per word.
 */
function runnerEnds(text: string): number[] {
  const ends: number[] = [];
  const manager = /(?:npm|pnpm|yarn|bun)(?=[\s@])/g;
  const space = /\s+/g;
  const verb = /(?:exec|dlx|x)(?![\w])/y;
  let gap = space.exec(text);
  for (let m = manager.exec(text); m && gap; m = manager.exec(text)) {
    while (gap && gap.index < manager.lastIndex) gap = space.exec(text);
    if (!gap) break;
    verb.lastIndex = gap.index + gap[0].length;
    if (verb.test(text) && ends[ends.length - 1] !== verb.lastIndex) ends.push(verb.lastIndex);
  }
  return ends;
}

/**
 * Each quoted command string that `command` hands to a shell. Without `hereStrings`, the operand of
 * `<<<` is left out: it is a program only where a shell reads it (`hereStringPrograms`).
 */
export function quotedCommandBodies(command: string, hereStrings = true): string[] {
  const reader = new QuotedReader(command);
  // `sh -c '…'` / `bash -lc "…"` / `bash -euo pipefail -c $'…'`. Tied to a shell name, not to any
  // `-c`: a bare `-c` in another command's quoted argument (`git commit -m "…-c…"`) is not a shell.
  // `-c` may sit in a cluster (`-lc`, `-xc`, the common cron and CI form); `\$?` accepts `$'…'`.
  reader.afterFlag(
    (from) => (from < 0 ? -1 : shellNameEnd(command, from)),
    /(?<=\s)-(?=[A-Za-z]*c)[A-Za-z]+\s+\$?['"]/g,
    false,
  );
  // `eval '…'` / `xargs "…"`; the unquoted form is handled by SHELL_KEYWORDS stripping.
  reader.after(/\b(?:eval|xargs)\s+['"]/g);
  // A here-string: `bash <<< "npm i evil"`.
  if (hereStrings) reader.after(/<<<\s*['"]/g);
  // `npm exec -c '…'`, `pnpm dlx --call="…"`: the runner path itself gates nothing positional here
  // (hasExecCallFlag), so the package is seen only through this string.
  const ends = runnerEnds(command);
  let at = 0;
  reader.afterFlag(
    (from) => {
      while (at < ends.length && ends[at]! < from) at++;
      return at < ends.length ? ends[at]! : -1;
    },
    /(?<=\s)(?:--call|-c)(?:=|\s)\s*['"]/g,
    true,
  );
  return reader.out;
}

/**
 * The command a package runner gives a package manager (`npx npm i evil`, `pnpm exec npm i evil`,
 * `corepack pnpm@9 exec yarn add evil`, `npx -y npm i evil`). The runner path would gate only the
 * manager's own name and miss the real package, so the rest of the line is read as a command.
 *
 * The two flag alternatives must stay mutually exclusive (a dash-led token, or a non-dash
 * `key=value` whose key holds no `=`), or the group has 2^N parse paths.
 */
export function runnerManagerBodies(command: string): string[] {
  const inner =
    /\s+(?:(?:-\S*|[^-\s=][^\s=]*=\S+)\s+)*((?:npm|pnpm|yarn|bun|pip|pip3|pipx|uv|uvx|python|python3|poetry|pdm)(?:@\S+)?\s[^\n]+)/y;
  const direct = [...command.matchAll(/(?:npx|bunx)(?=\s)/g)].map((m) => m.index + m[0].length);
  const out: string[] = [];
  let from = 0;
  for (const end of [...direct, ...runnerEnds(command)].sort((a, b) => a - b)) {
    if (end < from) continue;
    inner.lastIndex = end;
    const m = inner.exec(command);
    if (!m) continue;
    out.push(m[1]!);
    from = inner.lastIndex; // the body runs to the end of its line
  }
  return out;
}
