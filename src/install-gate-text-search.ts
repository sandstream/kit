/**
 * A search in text that cannot be the environment: `ls src | grep gh-token`, `git log | grep TOKEN`.
 *
 * `env | grep TOKEN` prints a token, and the token reader does not know what feeds a filter, so it
 * refused every filter whose pattern names one. Replaying a month of one agent's commands, about 65
 * were file lists, diffs and CI logs (kit-research issue 353, 2026-12-25). Such a filter is taken out
 * before the reader looks when every stage before it is one of the few programs below, which print
 * files, names or what a forge answers, and never their own environment.
 *
 * Kept, so still refused: a stage kit does not know (a script, `docker exec`, `ssh`), any stage that
 * names the environment, a token file or a credential, and a substitution or a variable as program.
 * Read without execution. Pure.
 */
import { shellPipelines, shellWords, shellWordValue } from "./install-gate-words.js";

/** Programs that print file names, file text or what comes in, given plain arguments. */
const TEXT = new Set(
  "ls cat head tail cut sort uniq tr wc grep egrep fgrep rg find du nl tac".split(" "),
);
const GIT = new Set(
  "blame branch diff grep log ls-files ls-remote ls-tree show shortlog stash status tag".split(" "),
);
/** What `gh` prints from the forge; `gh auth` prints a token. */
const GH = new Set(["api", "issue", "pr", "release", "repo", "run", "search", "workflow"]);
/** Names the environment, a store of tokens, or a program that starts another. */
const RISKY =
  /environ|(?:^|[\s/])(?:env|printenv|set|export|declare)(?:\s|$)|credential|netrc|hosts\.ya?ml|config\.ya?ml|\.ssh|\.aws|\.env|-exec|-ok|--pre\b|--pager|\$\(|`|<\(/i;
const FILTER = /^\s*(?:[ef]?grep|sed|awk)\s/;
const NOISE = /\s+(?:2>&1|2>\s*\/dev\/null)/g;

/** Does `stage` print only text of files or of the forge? */
function printsText(stage: string): boolean {
  const plain = stage.replace(NOISE, " ").trim();
  if (RISKY.test(plain) || /[<>]/.test(plain.replace(/"[^"]*"|'[^']*'/g, ""))) return false;
  const [head = "", ...args] = shellWords(plain).map(shellWordValue);
  if (head === "git") {
    const at = args[0] === "-C" ? 2 : 0;
    return GIT.has(args[at] ?? "");
  }
  return head === "gh" ? GH.has(args[0] ?? "") : TEXT.has(head);
}

/** `command` with `:` in place of each filter that such text feeds. */
export function withoutTextSearches(command: string): string {
  if (!command.includes("|")) return command;
  let out = command;
  for (const stages of shellPipelines(command)) {
    for (let i = 1; i < stages.length && printsText(stages[i - 1]!); i++) {
      const stage = stages[i]!;
      if (FILTER.test(stage) && !RISKY.test(stage) && stage.length > 5)
        out = out.replace(`|${stage}`, "| : ");
    }
  }
  return out;
}
