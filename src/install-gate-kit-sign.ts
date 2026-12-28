/**
 * An agent signing kit's own profile or policy.
 *
 * The signed `[scope]` in `.kit-profile.toml` is what the egress, fs and secret gates trust, and the
 * signed `.kit-policy.toml` is kit's rule set; `profile/sign.ts` says why: a file anyone can edit
 * cannot gate an autonomous agent. kit-research measured that `gate-bash` passed both
 * `kit profile sign` and `kit policy sign` (kit 7.16.0), so an agent could edit the scope and sign
 * it with the machine's key. Here both are refused: the person signs, in their own terminal, as
 * with `kit env switch prod` (`install-gate-env-switch`). The key file is guarded with the other
 * home credential stores (`home-credential-stores`).
 *
 * Read: kit under its own names, through a package runner or `node dist/cli.js`, behind wrappers,
 * in a shell string, a script file and `kit run -- …`. `kit profile` and `kit policy` without
 * `sign` (show, verify) pass.
 *
 * Declared limits: another program that calls kit (`osascript` typing into a terminal, a script
 * kit does not read), and a person who runs a command an agent wrote for them. Read without
 * execution. Pure.
 */
import { bin } from "./install-gate-hooks.js";
import { KIT_HEADS, kitArguments, program } from "./install-gate-kit-run.js";
import type { Refusal } from "./install-gate-next-step.js";
import { TERMINAL_WRAPPERS } from "./install-gate-persistence.js";
import { warnsOnly } from "./install-gate-script-rule.js";
import { readCommand, type Tamper, type WordsReader } from "./install-gate-tamper.js";

const SIGNED = new Set(["profile", "policy"]);
const KIND = "signs kit's own scope";
/** A command without both words can hold no signing. */
const MENTIONED = /\b(?:profile|policy)\b[\s\S]*\bsign\b/i;

/** kit's own words, without the global options that may stand before the command. */
function withoutLeading(args: readonly string[]): readonly string[] {
  let i = 0;
  while (args[i]?.startsWith("-")) i += args[i] === "--env" ? 2 : 1;
  return args.slice(i);
}

/** Whether the words after `kit` sign the profile or the policy, followed through `kit run --`. */
function signs(words: readonly string[]): boolean {
  let args = kitArguments(words);
  while (args) {
    const command = withoutLeading(args);
    if (command[0] === "run") {
      args = kitArguments(withoutLeading(command.slice(1).filter((w) => w !== "--")));
      continue;
    }
    const [noun = "", ...rest] = command;
    return SIGNED.has(noun) && rest.filter((w) => !w.startsWith("-"))[0] === "sign";
  }
  return false;
}

/** Programs that run the command they are given, in a terminal or again and again. */
const TERMINALS = new Set([...TERMINAL_WRAPPERS, "watch", "spawn"]);

/** Where kit's own words can start in `words`. */
function kitAt(words: readonly string[], head: string): number {
  if (KIT_HEADS.includes(program(head))) return 0;
  const at = words.findIndex((w) => KIT_HEADS.includes(program(w)));
  return at < 0 ? words.length : at;
}

const READER: WordsReader = {
  find(words) {
    const head = bin(words[0] ?? "");
    const texts = TERMINALS.has(head) ? words.slice(1).filter((w) => /\s/.test(w)) : [];
    const inner = texts.map((text) => readCommand(text, READER)).find(Boolean);
    if (inner) return inner;
    return signs(words.slice(kitAt(words, head))) ? { kind: KIND, named: words.join(" ") } : null;
  },
  heads: new Set([...KIT_HEADS, ...TERMINALS, "xargs"]),
};

const refusal = ({ named }: Tamper): Refusal => ({
  reason:
    `${KIND} (${named.length > 120 ? `${named.slice(0, 117)}...` : named}): the signature is what ` +
    "lets kit trust the scope, so an agent does not sign it (fail-closed). Ask the person to " +
    "review the change and run the sign command in their own terminal.",
  refusal: KIND,
});

/** The refusal of a `kit profile sign` or `kit policy sign` in a command, data-only here-documents removed. */
export function kitSignRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const texts = [heredocs.command, ...heredocs.expansions];
  if (!texts.some((text) => MENTIONED.test(text.replace(/["'\\]/g, "")))) return null;
  const found = texts.map((text) => readCommand(text, READER)).find(Boolean);
  return found && !warnsOnly(refusal(found)) ? refusal(found) : null;
}
