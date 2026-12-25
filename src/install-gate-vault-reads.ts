/**
 * A vault secret printed where the agent reads it.
 *
 * `op read op://…`, `vault kv get …` and `ksm secret get --unmask` passed `gate-bash`, which refuses
 * `gh auth token` for the same reason: the value reaches the transcript and every log of it
 * (kit-research `keeper-privileged-access-vs-kit`; the owner's decision of 2026-12-25).
 *
 * What decides is where the value goes, not that it is read:
 *   - refused: the command's own output, also after `cat`, `jq`, `tee` and other tools that pass text
 *     on; `echo "$(op read …)"`; and `X=$(op read …); echo "$X"`;
 *   - passes: piped into a program that uses it (`| docker login --password-stdin`), an argument or
 *     variable of another command (`curl -H "…$(op read …)"`, `X=$(op read …) deploy`), a file
 *     (`> key.pem`), a status check (`>/dev/null`), and `op run -- …`, `doppler run`, `ksm exec`.
 *
 * Not covered: a program that prints what it is given (`node -e`), the value read back from a file, a
 * variable printed by a later tool call, `ssh` and `docker exec`, and a redirect of a whole group
 * (`{ …; } > file`), which is refused. Read without execution. Pure.
 */
import { MAX_DEPTH, bin } from "./install-gate-hooks.js";
import type { Refusal } from "./install-gate-next-step.js";
import { shellProgram } from "./install-gate-pipe-interp.js";
import { maskSubstitutions } from "./install-gate-substitutions.js";
import { OUTPUT } from "./install-gate-token-reads.js";
import { shellPipelines, shellWords, shellWordValue } from "./install-gate-words.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";
import { vaultReadCommand } from "./vault-read-commands.js";

/** Tools that write what they read, or a part of it. */
const PASSES_ON = new Set(
  (
    "cat tee jq yq head tail grep egrep fgrep rg sed awk tr cut sort uniq fold fmt column nl tac rev " +
    "less more base64 xxd od hexdump strings xargs paste"
  ).split(" "),
);
const PLACE = /\u0000vault(\d+)\u0000/g;
const LEAD = /^(?:(?:if|then|else|elif|do|while|until|time|!)(?=\s)|[({\s])+/;
/** Standard output sent to a file or a device, not `2>` and not a copy of another stream. */
const TO_FILE = /^(?:1?>>?\|?|&>>?|>&)(?!&)(.*)$/;
const TERMINAL = /^\/dev\/(?:stdout|stderr|tty|fd\/[12])$/;

/** What each `$(…)` or `<(…)` of a text prints, and the variables that hold one. */
interface Held {
  bodies: (string | null)[];
  variables: Map<string, string>;
}

function sentToFile(words: readonly string[]): boolean {
  return words.some((word, i) => {
    const found = TO_FILE.exec(word);
    if (!found) return false;
    const target = shellWordValue(found[1] || (words[i + 1] ?? ""));
    return !TERMINAL.test(target) && !/^&?\d$/.test(target);
  });
}

/** `grep -q`, `grep -c` and `jq keys` say something about the text without passing it on. */
function onlyCounts(tool: string, args: readonly string[]): boolean {
  if (/^[ef]?grep$|^rg$/.test(tool))
    return args.some((a) => /^-[a-zA-Z]*[qcl]/.test(a) || /^--(?:quiet|count)/.test(a));
  return /^[jy]q$/.test(tool) && args.some((a) => /(?:^|[|\s.])(?:keys|length)\s*$/.test(a));
}

/** A secret that an `echo`, `printf` or `cat` writes out of a substitution or a variable. */
function printedValue(words: readonly string[], held: Held): string | null {
  for (const word of words) {
    if (word.startsWith("'")) continue;
    for (const m of word.matchAll(PLACE)) {
      const found = held.bodies[Number(m[1])];
      if (found) return found;
    }
    for (const [name, found] of held.variables)
      if (
        new RegExp(`\\$(?:${name}(?![A-Za-z0-9_])|\\{${name}(?![A-Za-z0-9_])(?!:?\\+))`).test(word)
      )
        return found;
  }
  return null;
}

/** The secret one stage writes to its output, given the one it is fed. */
function stageOutput(text: string, fed: string | null, held: Held, depth: number): string | null {
  const raw = shellWords(text.replace(LEAD, ""));
  if (sentToFile(raw)) return null;
  const values = raw.map((w) => shellWordValue(w).replace(/[)}]+$/, "")).filter(Boolean);
  while (/^[A-Za-z_]\w*=/.test(values[0] ?? "")) values.shift();
  const { argv } = unwrapCommandWrappers(values);
  if (argv.length === 0) return null;
  const [tool, args] = [bin(argv[0]!), argv.slice(1)];
  const own = vaultReadCommand(tool, args);
  if (own) return own;
  const inner = shellProgram(text);
  if (inner && typeof inner.source === "number")
    return secretOutput(inner.args[inner.source] ?? "", depth + 1);
  if (OUTPUT.has(tool)) {
    const printed = printedValue(raw.slice(1), held);
    if (printed) return printed;
  }
  return fed && PASSES_ON.has(tool) && !onlyCounts(tool, args) ? fed : null;
}

/** The vault read whose value `command` writes to its standard output, or null. */
function secretOutput(command: string, depth = 0): string | null {
  if (depth > MAX_DEPTH) return null;
  const text = command.replace(/`([^`\\]+)`/g, "$($1)");
  const { masked, bodies } = maskSubstitutions(text, "$<", (i) => `\u0000vault${i}\u0000`);
  const held: Held = {
    bodies: [...bodies].map((body) => secretOutput(body, depth + 1)),
    variables: new Map(),
  };
  for (const m of masked.matchAll(/\b([A-Za-z_]\w*)=["']?\u0000vault(\d+)\u0000/g)) {
    const found = held.bodies[Number(m[2])];
    if (found) held.variables.set(m[1]!, found);
  }
  for (const stages of shellPipelines(masked)) {
    let flowing: string | null = null;
    for (const stage of stages) flowing = stageOutput(stage, flowing, held, depth);
    if (flowing) return flowing;
  }
  return null;
}

/** The gate's refusal, read from the command with data-only here-documents removed. */
export function vaultReadRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const named = [heredocs.command, ...heredocs.expansions]
    .map((c) => secretOutput(c))
    .find(Boolean);
  if (!named) return null;
  return {
    reason: `prints a vault secret (${named}); the value reaches the transcript and every log of it (fail-closed)`,
    refusal: "prints a vault secret",
  };
}
