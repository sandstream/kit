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
 * `kit broker enforce` re-signs the profile with `enforce_runtime` set, so it is refused too;
 * `kit broker enforce-readiness` only reads. A verb or noun the shell fills in (`kit profile $V`)
 * is refused as unread, the gate's fail-closed convention. kit's MCP tool `kit_run` asks here
 * before it runs a command (`argvSignRefusal`).
 *
 * Read: kit under its own names, through a package runner or `node dist/cli.js`, behind wrappers,
 * in a shell string, a script file and `kit run -- …`. `kit profile` and `kit policy` without
 * `sign` (show, verify) pass.
 *
 * Declared limits: another program that calls kit (`osascript` typing into a terminal, a script
 * kit does not read), and a person who runs a command an agent wrote for them. Read without
 * execution. Pure.
 */
import { splitHeredocs } from "./install-gate-heredoc.js";
import { bin, quoteWord } from "./install-gate-hooks.js";
import { KIT_HEADS, kitArguments, program } from "./install-gate-kit-run.js";
import type { Refusal } from "./install-gate-next-step.js";
import { TERMINAL_WRAPPERS } from "./install-gate-persistence.js";
import { warnsOnly } from "./install-gate-script-rule.js";
import { readCommand, type Tamper, type WordsReader } from "./install-gate-tamper.js";
import { resolvedTexts } from "./install-gate-shell-vars.js";

const KIND = "signs kit's own scope";
const UNREAD = "signs kit's own scope, or a command kit cannot read";
/** A word the shell fills in or expands. */
const COMPUTED = /[$`*?[{]/;
/** A command without one of these can hold no kit command: kit's names, its entry file, a variable. */
const MENTIONED = /kit|profile|policy|broker|sign|enforce|cli\.[cm]?[jt]s|\$/i;
/** The verbs that sign, per noun. `broker enforce` re-signs the profile. */
const SIGNING: Record<string, string> = { profile: "sign", policy: "sign", broker: "enforce" };

/** kit's own words, without the global options that may stand before the command. */
function withoutLeading(args: readonly string[]): readonly string[] {
  let i = 0;
  while (args[i]?.startsWith("-")) i += args[i] === "--env" ? 2 : 1;
  return args.slice(i);
}

/** What `noun verb` does: sign, a command kit cannot read, or null. */
function verdict(noun: string, verb: string): string | null {
  // `kit $X …`: the shell may split the word or drop it, so what follows says nothing (fail-closed).
  if (COMPUTED.test(noun)) return UNREAD;
  const signing = SIGNING[noun];
  if (!signing) return null;
  if (verb === signing) return KIND;
  return COMPUTED.test(verb) ? UNREAD : null;
}

/**
 * What the words after `kit` do: sign (`profile sign`, `policy sign`, and `broker enforce`, which
 * re-signs the profile), a command kit cannot read (`kit profile $V`, `xargs kit profile`), or
 * null. Followed through `kit run --`.
 */
function signs(words: readonly string[]): string | null {
  let args = kitArguments(words);
  while (args) {
    const command = withoutLeading(args);
    if (command[0] === "run") {
      args = kitArguments(withoutLeading(command.slice(1).filter((w) => w !== "--")));
      continue;
    }
    const [noun = "", ...rest] = command;
    return verdict(noun, rest.filter((w) => !w.startsWith("-"))[0] ?? "");
  }
  return null;
}

/** Programs that run the command they are given, in a terminal or again and again. */
const TERMINALS = new Set([...TERMINAL_WRAPPERS, "watch", "spawn"]);

/** Where kit's own words can start in `words`. */
function kitAt(words: readonly string[], head: string): number {
  if (KIT_HEADS.includes(program(head))) return 0;
  const at = words.findIndex((w) => KIT_HEADS.includes(program(w)));
  return at < 0 ? words.length : at;
}

/** `text` with line continuations joined, then quotes and backslashes removed. */
const stripped = (text: string): string => text.replace(/\\\r?\n/g, "").replace(/["'\\]/g, "");

/** A signing word inside any text, no word boundaries: `kit profile\nsign` holds `sign` too. */
const SIGNING_TEXT = /profile|policy|broker|sign|enforce/i;

/**
 * Under `xargs`, standard input adds words and a replace token can stand for any word, so xargs's
 * options are not parsed: a command whose text holds a signing word anywhere, as written or with
 * quotes and backslashes removed, is refused as unread. Fail-closed: that also refuses
 * `xargs kit profile verify` and `xargs grep design`. Declared limits: words that come only from
 * input kit does not see (a file, another program's output: `rev | xargs -J x kit x`), and words
 * spelled with escapes a program decodes (`$'\x70…'`, `printf '\x70…'`), as for a script kit does
 * not read.
 */
function pipedVerdict(words: readonly string[], head: string, full: string): string | null {
  if (SIGNING_TEXT.test(full) || SIGNING_TEXT.test(words.join(" "))) return UNREAD;
  // `cat f | xargs kit`, `xargs -I% kit % x`, `xargs kit $X`: the noun is not a word kit can read.
  const at = kitAt(words, head);
  if (at >= words.length) return null;
  const args = kitArguments(words.slice(at));
  const noun = args ? (withoutLeading(args)[0] ?? "") : "";
  return /^[a-z][a-z-]*$/.test(noun) && noun !== "run" ? null : UNREAD;
}

/**
 * A reader that finds only the kind `want`, so a refused signing is never hidden by an unread one.
 * Under `xargs` (`piped`), also inside a shell string it runs, `pipedVerdict` decides.
 */
const readerOf = (want: string, full: string, piped = false): WordsReader => {
  const reader: WordsReader = {
    find(words) {
      const head = bin(words[0] ?? "");
      const xargs = head === "xargs";
      const nested = xargs || piped ? readerOf(want, full, true) : reader;
      const texts = TERMINALS.has(head) || xargs ? words.slice(1).filter((w) => /\s/.test(w)) : [];
      const inner = texts.map((text) => readCommand(text, nested)).find(Boolean);
      if (inner) return inner;
      const at = kitAt(words, head);
      const kind = xargs || piped ? pipedVerdict(words, head, full) : signs(words.slice(at));
      return kind === want ? { kind, named: words.join(" ") } : null;
    },
    heads: new Set([...KIT_HEADS, ...TERMINALS, "xargs"]),
  };
  return reader;
};

const refusal = ({ kind, named }: Tamper): Refusal => ({
  reason:
    `${kind} (${named.length > 120 ? `${named.slice(0, 117)}...` : named}): the signature is what ` +
    "lets kit trust the scope, so an agent does not sign it (fail-closed). Ask the person to " +
    "review the change and run the sign command in their own terminal.",
  refusal: KIND,
  ...(kind === UNREAD ? { unread: true as const } : {}),
});

/** The refusal of a `kit profile sign` or `kit policy sign` in a command, data-only here-documents removed. */
export function kitSignRefusal(
  heredocs: { command: string; expansions: string[] },
  raw: string = heredocs.command,
): Refusal | null {
  const texts = [heredocs.command, ...heredocs.expansions];
  if (![raw, ...texts].some((text) => MENTIONED.test(text) || MENTIONED.test(stripped(text))))
    return null;
  // `V=sign; kit profile $V`: read again with the variables written in.
  const resolved = texts.flatMap((text) =>
    resolvedTexts(text)
      .filter((r) => !r.quoted)
      .map((r) => r.text),
  );
  // Everything the command holds, here-document bodies and variables included, quotes removed.
  const joined = [raw, ...texts, ...resolved].join("\n");
  const full = `${joined}\n${stripped(joined)}`;
  const signed = [...texts, ...resolved]
    .map((text) => readCommand(text, readerOf(KIND, full)))
    .find(Boolean);
  if (signed) return refusal(signed);
  const unread = resolved.map((text) => readCommand(text, readerOf(UNREAD, full))).find(Boolean);
  return unread && !warnsOnly(refusal(unread)) ? refusal(unread) : null;
}

/** The same for an argument list no shell reads: the command of kit's MCP tool `kit_run`. */
export function argvSignRefusal(argv: readonly string[]): string | null {
  const command = argv.map(quoteWord).join(" ");
  return kitSignRefusal(splitHeredocs(command), command)?.reason ?? null;
}
