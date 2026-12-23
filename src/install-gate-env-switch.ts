/**
 * An agent switching the project to production.
 *
 * `kit env switch prod` unlocks production credentials. Its question answers no without a terminal,
 * but `--non-interactive`, `CI=1` and `KIT_NON_INTERACTIVE=1` skip it, and only the last one was
 * refused. The owner decided on 2026-12-22 that `gate-bash` refuses the switch itself, however the
 * question is answered: the person runs it in their own terminal. `dev` and `staging` pass.
 *
 * Read: kit under its own names, through a package runner or `node dist/cli.js`, with flags anywhere,
 * behind wrappers, in a shell string, a script file, `kit run -- …` or a terminal wrapper
 * (`script -qc`), and a target kit cannot read (`$ENV`), which in a script file is only a notice.
 * A write to `.kit/active-env.json`, the file the switch writes, reaches the same state and is
 * refused too, also by the Write and Edit tools (`gate-self-protect`). `kit_run` of kit's own MCP
 * server asks here before it runs a command.
 *
 * `kit env switch` takes exactly the names in `KNOWN_ENVS` (`env-switch.ts`): `prod` has no other
 * spelling. `--env prod`, `KIT_ENV` and `NODE_ENV` choose config sections and do not switch.
 *
 * Declared limits: another program that calls kit, and one that writes the file itself.
 * Read without execution. Pure.
 */
import { splitHeredocs } from "./install-gate-heredoc.js";
import { bin, quoteWord } from "./install-gate-hooks.js";
import { KIT_HEADS, kitArguments, program } from "./install-gate-kit-run.js";
import type { Refusal } from "./install-gate-next-step.js";
import { TERMINAL_WRAPPERS } from "./install-gate-persistence.js";
import { warnsOnly } from "./install-gate-script-rule.js";
import { resolvedTexts } from "./install-gate-shell-vars.js";
import { readCommand, type Tamper, type WordsReader } from "./install-gate-tamper.js";
import { writtenTargets } from "./install-gate-tamper-linux.js";

/** The names `kit env switch` takes for production; `install-gate-env-switch.test.ts` holds both sets to `KNOWN_ENVS`. */
export const PRODUCTION = new Set(["prod"]);
/** The names that are not production. */
export const OTHERS = new Set(["dev", "staging"]);
export const ACTIVE_ENV_FILE = /(?:^|[\\/])active-env\.json$/i;

/** A command without any of these words can hold neither a switch nor a write to the file. */
const MENTIONED = /switch|\benv\b/i;
const SWITCH = "switches to production";
const UNREAD = "switches to an environment kit cannot read";
/** A word the shell fills in or expands. */
const COMPUTED = /[$`*?[{]/;

/** kit's own words, without the global options that may stand before the command. */
function withoutLeading(args: readonly string[]): readonly string[] {
  let i = 0;
  while (args[i]?.startsWith("-")) i += args[i] === "--env" ? 2 : 1;
  return args.slice(i);
}

/** What the words after `kit` do: the switch, one kit cannot read, or null. */
function switched(args: readonly string[], piped: boolean): string | null {
  const [command, ...rest] = withoutLeading(args);
  const words = rest.filter((w) => !w.startsWith("-"));
  if (command !== "env") return null;
  const [verb = "", ...targets] = words;
  const named = targets.some((t) => PRODUCTION.has(t));
  if (verb !== "switch") return named && COMPUTED.test(verb) ? UNREAD : null; // `kit env $V prod`
  if (named) return SWITCH;
  // `xargs -I% kit env switch %`: only a name written out says which environment it is.
  const unread = piped
    ? !targets.some((t) => OTHERS.has(t))
    : targets.some((t) => COMPUTED.test(t));
  return unread ? UNREAD : null;
}

/** The same for a whole command, followed through `kit run -- kit …`. */
function switchOf(words: readonly string[], piped: boolean): string | null {
  let args = kitArguments(words);
  while (args) {
    const command = withoutLeading(args);
    if (command[0] !== "run") return switched(command, piped);
    args = kitArguments(withoutLeading(command.slice(1)));
  }
  return null;
}

/** Where kit's own words can start in `words`; past the end when nowhere. */
function kitAt(words: readonly string[], head: string): number {
  if (KIT_HEADS.includes(program(head))) return 0;
  const named = (w: string) => KIT_HEADS.includes(program(w));
  // `mise exec -- kit …`, `doppler run -- kit …`: any program that runs what follows `--`.
  const at = TERMINALS.has(head) || head === "xargs" ? words.findIndex(named) : words.indexOf("--");
  if (at < 0) return words.length;
  return words[at] === "--" ? at + 1 : at;
}

/** The switch in one command's words, of the kind `want`. */
function findSwitch(words: string[], want: string): Tamper | null {
  const head = bin(words[0] ?? "");
  const named = words.join(" ");
  // `script -qc 'kit env switch prod'`: a text of its own. The words themselves are read below.
  const texts = TERMINALS.has(head) ? words.slice(1).filter((w) => /\s/.test(w)) : [];
  const inner = texts.map((text) => readCommand(text, readerOf(want))).find(Boolean);
  if (inner) return inner;
  if (want === SWITCH && writtenTargets(words).some((p) => ACTIVE_ENV_FILE.test(p)))
    return { kind: "writes the active environment", named };
  // `echo prod | xargs kit env switch`: the target comes on standard input.
  const kind = switchOf(words.slice(kitAt(words, head)), head === "xargs");
  return kind === want ? { kind, named } : null;
}

/** Programs that run the command they are given, in a terminal or again and again. */
const TERMINALS = new Set([...TERMINAL_WRAPPERS, "watch", "spawn"]);
const HEADS = new Set([...KIT_HEADS, ...TERMINALS, "cp", "mv", "install", "ln", "tee", "sed"]);
const readerOf = (want: string): WordsReader => ({
  find: (words) => findSwitch(words, want),
  heads: HEADS,
});

const refusal = ({ kind, named }: Tamper): Refusal => ({
  reason:
    `${kind} (${named.length > 120 ? `${named.slice(0, 117)}...` : named}): that unlocks production ` +
    "credentials, so an agent does not do it (fail-closed). Ask the person to run " +
    "`kit env switch prod` in their own terminal.",
  refusal: "switches to production",
  ...(kind === UNREAD ? { unread: true as const } : {}),
});

/** The refusal of a switch to production in a command, read with data-only here-documents removed. */
export function envSwitchRefusal(heredocs: {
  command: string;
  expansions: string[];
}): Refusal | null {
  const texts = [heredocs.command, ...heredocs.expansions];
  if (!texts.some((text) => MENTIONED.test(text.replace(/["'\\]/g, "")))) return null;
  const find = (want: string, text: string) => readCommand(text, readerOf(want));
  let found = texts.map((text) => find(SWITCH, text)).find(Boolean);
  // `E=dev; kit env switch $E`: unread is what stays unread with the variables written in.
  found ??= texts
    .flatMap((text) => resolvedTexts(text).filter((read) => !read.quoted))
    .map(({ text }) => find(UNREAD, text))
    .find(Boolean);
  return found && !warnsOnly(refusal(found)) ? refusal(found) : null;
}

/** The same for an argument list no shell reads: the command of kit's MCP tool `kit_run`. */
export function argvSwitchRefusal(argv: readonly string[]): string | null {
  return envSwitchRefusal(splitHeredocs(argv.map(quoteWord).join(" ")))?.reason ?? null;
}
