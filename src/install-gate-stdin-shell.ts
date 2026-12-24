/**
 * Does a shell run what a command reads on stdin?
 *
 * `bash <<EOF` was read as a script and `sudo bash <<EOF`, `ssh host <<EOF` and
 * `docker exec -i c sh <<EOF` were not: only a shell at the head of the command counted, so the
 * body was taken for data and the gate passed it. Here the stage is read through the wrappers
 * (`install-gate-wrappers`) and the container and remote carriers (`gate-bash-remote`) kit already
 * knows, and through `su`, `xargs`, `eval`, a shell's own `-c` string and the launchers of
 * `install-gate-launchers` (`kit run -- bash <<EOF`).
 *
 * A head kit cannot name (`$SHELL <<EOF`) counts as a shell. That does not refuse the command: the
 * text is then read like any other command, and refused only for what it holds. A command that is
 * no shell (`cat`, `psql`, `python3`, `git commit -F -`) leaves the text as data.
 *
 * Not covered: a program that runs its input in its own way (`at`, `crontab -`,
 * `xargs -I{} sh -c '{}'`), an unknown wrapper, and a container whose image starts a shell.
 *
 * Read without execution. Pure.
 */
import { REMOTE_CARRIERS, remoteCommand } from "./gate-bash-remote.js";
import { bin, MAX_DEPTH, quoteWord } from "./install-gate-hooks.js";
import { launchedLines } from "./install-gate-launchers.js";
import { UnreadableNesting } from "./install-gate-nested-budget.js";
import { commandWords, isShellName, shellProgram } from "./install-gate-pipe-interp.js";
import { maskSubstitutions } from "./install-gate-substitutions.js";
import { shellPipelines, shellWords, shellWordValue } from "./install-gate-words.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";

const STDIN_FILE = /^\/(?:dev\/stdin|dev\/fd\/0|proc\/self\/fd\/0)$/;
const USER_SWITCHES = new Set(["su", "runuser"]);
/** `sudo -s` and `sudo -i` start a shell when no command follows. */
const SUDO_SHELL = /^(?:-[A-Za-z]*[si]|--shell|--login)$/;
/** Words before the command itself: `if`, `!`, `(`, `{`. */
const LEAD = /^(?:(?:if|then|else|elif|do|while|until|time)(?=\s)|[!({\s])+/;
/** What closes a group: its input goes to the commands inside it. */
const GROUP_END = /^\s*(?:[})]|(?:fi|done|esac)(?=[\s<]|$))/;

const quoted = (words: readonly string[]): string => words.map(quoteWord).join(" ");

/** Does the first stage of any pipeline in `text`, or a later one, run its stdin? */
const anyStageRuns = (text: string, depth: number): boolean =>
  depth > MAX_DEPTH ||
  shellPipelines(text).some((stages) => stages.some((stage) => stageRuns(stage, depth)));

const XARGS_VALUE = /^-[dEILnPsa]$/;

/** `xargs [-0 …] sh -c`: the piped text becomes the `-c` program. */
function xargsRuns(args: readonly string[]): boolean {
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-")) {
    if (/^-(I|i|-replace)/.test(args[i]!)) return false;
    i += XARGS_VALUE.test(args[i]!) ? 2 : 1;
  }
  const shell = shellProgram(quoted(args.slice(i)));
  return shell !== null && shell.source === shell.args.length;
}

/** `su [-] [user] [-c cmd]`: the command, or a login shell that reads stdin. */
function userSwitchRuns(args: readonly string[], depth: number): boolean {
  const at = args.findIndex((a) => /^(?:-[a-z]*c|--(?:session-)?command(?:=|$))/.test(a));
  if (at < 0) return true;
  const glued = /^(?:-[a-z]*c|--[a-z-]+=)(.+)$/s.exec(args[at]!)?.[1];
  return anyStageRuns(glued ?? args[at + 1] ?? "", depth + 1);
}

/** `docker exec -i c sh`, `kubectl exec … -- sh`, `ssh host [cmd]`: the command run there. */
function remoteRuns(head: string, args: readonly string[], depth: number): boolean {
  const inner = remoteCommand(head, args);
  if (!inner) return head === "ssh" && args.some((a) => !a.startsWith("-")); // a login shell
  if ("text" in inner) return anyStageRuns(inner.text, depth + 1);
  const at = inner.words.findIndex((w) => isShellName(bin(w)) || USER_SWITCHES.has(bin(w)));
  return at >= 0 && anyStageRuns(quoted(inner.words.slice(at)), depth + 1);
}

/** A shell with these arguments: does it read its program from stdin? */
function shellRuns(argv: readonly string[], depth: number): boolean {
  const shell = shellProgram(quoted(argv));
  if (!shell || typeof shell.source !== "number") return shell?.source === "stdin";
  const program = shell.args[shell.source];
  if (program === undefined) return false;
  if (!/^(?:-[A-Za-z]*c|--command)$/.test(shell.args[shell.source - 1] ?? ""))
    return STDIN_FILE.test(program);
  return anyStageRuns(program, depth + 1);
}

function argvRuns(argv: readonly string[], depth: number): boolean {
  const head = bin(argv[0]!);
  const args = argv.slice(1);
  if (/[$`]/.test(head)) return true;
  if (isShellName(head)) return shellRuns(argv, depth);
  if (head === "eval") return anyStageRuns(args.join(" "), depth + 1);
  if (head === "source" || head === ".") return STDIN_FILE.test(args[0] ?? "");
  if (head === "xargs") return xargsRuns(args);
  if (USER_SWITCHES.has(head)) return userSwitchRuns(args, depth);
  if (REMOTE_CARRIERS.has(head)) return remoteRuns(head, args, depth);
  return launcherRuns(argv, depth);
}

/** `kit run -- bash`: does the command behind the launchers run its stdin? */
function launcherRuns(argv: readonly string[], depth: number): boolean {
  try {
    return launchedLines(argv).some((line) => anyStageRuns(line, depth + 1));
  } catch (error) {
    // Too many launchers to follow: the text is read as commands.
    if (error instanceof UnreadableNesting) return true;
    throw error;
  }
}

/** Does a shell run what this pipeline stage reads on stdin, itself or through `>(…)`? */
function stageRuns(text: string, depth = 0): boolean {
  if (
    text.includes(">(") &&
    maskSubstitutions(text, ">", () => "x").bodies.some((body) => anyStageRuns(body, depth + 1))
  )
    return true;
  const words = commandWords(text.replace(LEAD, ""))
    .map((w) => (/['"$`(]/.test(w) ? w : w.replace(/[)}]+$/, "")))
    .filter(Boolean)
    .map(shellWordValue);
  const { argv, unverifiable } = unwrapCommandWrappers(words);
  if (argv.length > 0) return argvRuns(argv, depth);
  if (unverifiable.length > 0) return words.some((w) => isShellName(bin(w)));
  return /^(?:sudo|doas)$/.test(bin(words[0] ?? "")) && words.some((w) => SUDO_SHELL.test(w));
}

export const runsStdin = (stage: string): boolean => stageRuns(stage);

/** Does a shell run the text a here-document or here-string gives a stage of `line`? */
function lineRuns(line: string, fed: RegExp): boolean {
  return shellPipelines(line).some((stages) => {
    const at = stages.findIndex((stage) => shellWords(stage).some((w) => fed.test(w)));
    return at >= 0 && stages.slice(at).some((stage) => stageRuns(stage));
  });
}

/** Does `line` end with a backslash that joins the next line to it? */
export function goesOn(line: string): boolean {
  let at = line.length;
  while (at > 0 && line[at - 1] === "\\") at--;
  return (line.length - at) % 2 === 1;
}

/** `line` with each `$(…)` taken out, and the text inside each: a command line of its own. */
function commandTexts(line: string): string[] {
  const { masked, bodies } = maskSubstitutions(line, "$", () => "$()");
  return [masked, ...bodies];
}

const HEREDOC_WORD = /<<(?!<)/;

/**
 * Follows the command lines of one text, without its here-document bodies, and says of each line
 * that opens a here-document whether a shell runs the body.
 */
export class HeredocReaders {
  /** A shell that reads stdin stands in the lines so far, so a group around it may feed it. */
  private shellSeen = false;
  private continued = "";

  /** `next` is the line after the bodies: a line that ends with `|` goes on there. */
  runs(line: string, next: string): boolean {
    const full = this.continued + line + (/\|\s*$/.test(line) ? ` ${next}` : "");
    return (
      commandTexts(full).some((text) => lineRuns(text, HEREDOC_WORD)) ||
      (this.seen(full) &&
        shellPipelines(full).some((stages) =>
          stages.some((stage) => GROUP_END.test(stage) && HEREDOC_WORD.test(stage)),
        ))
    );
  }

  /** Take a line that is part of the command. */
  add(line: string): void {
    const full = this.continued + line;
    this.continued = goesOn(line) ? full.slice(0, -1) : "";
    if (!goesOn(line)) this.seen(full);
  }

  private seen(line: string): boolean {
    // Only the first stage of a pipeline reads the group's stdin; a later one reads the pipe.
    return (this.shellSeen ||= commandTexts(line).some((text) =>
      shellPipelines(text).some((stages) => stageRuns(stages[0] ?? "")),
    ));
  }
}

/** Each here-string operand in `text` that a shell runs (`sudo bash <<< '…'`, `cat <<< '…' | sh`). */
export function hereStringPrograms(text: string): string[] {
  if (!text.includes("<<<")) return [];
  const out: string[] = [];
  for (const stages of shellPipelines(text)) {
    let runs = false;
    for (const stage of [...stages].reverse()) {
      runs ||= stageRuns(stage);
      const words = shellWords(stage);
      const at = runs ? words.findIndex((w) => /^\d*<<</.test(w)) : -1;
      if (at < 0) continue;
      const glued = words[at]!.replace(/^\d*<<</, "");
      const operand = shellWordValue(glued || (words[at + 1] ?? ""));
      if (operand) out.push(operand);
    }
  }
  return out;
}
