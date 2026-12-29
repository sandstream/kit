/**
 * An agent weakening one of kit's own controls through the environment.
 *
 * `kit triage` and `kit upgrade --self` hold back a release younger than the cooling period
 * (14 days by default). Two variables decide it for one run, and win over `.kit.toml`
 * (`triage-cooling.ts`, `limitFrom` and `enforceFrom`): `KIT_COOLING_ENFORCE=0` turns the hold
 * into a warning and `KIT_MIN_RELEASE_AGE_DAYS=0` shortens it to nothing. `gate-bash` passed
 * `KIT_COOLING_ENFORCE=0 kit triage npm left-pad` and `export KIT_COOLING_ENFORCE=0` with exit 0,
 * so an agent could install a release published an hour ago (kit-research
 * `nadella-fire-physics-vs-kit`). Changing a control kit holds is the person's call, as changing
 * antivirus is, so the gate names the assignment and asks for the person.
 *
 * The same holds for the other switches in `SWITCHES`: each names the value that weakens a
 * control and the file that reads it. `KIT_READ_ONLY` is not one: setting it only adds refusals.
 *
 * Read where an assignment takes effect: a prefix (`X=0 cmd`), after a wrapper (`env X=0 cmd`,
 * `sudo X=0 cmd`), `export`/`declare`/`typeset`/`local`/`readonly`, cmd's `set X=0` and
 * `setx X 0`, PowerShell's `$env:X = 0`, `Set-Item env:X 0` and
 * `[Environment]::SetEnvironmentVariable('X', '0')`, through `sh -c`, `$(…)` and
 * `powershell -Command`. A value the gate cannot read (`$Y`, a substitution) is refused.
 * `KIT_NON_INTERACTIVE=1` and `KIT_ADVISORIES=0` are allowed as a prefix of one command (`X=1 cmd`,
 * `env X=1 cmd`) whose program kit can read and that is not kit: `node --test`, `node x.js`, `pytest`
 * (owner decisions 2026-12-22 and 2026-12-25, `install-gate-kit-run`). It changes nothing in such a program, and one that starts kit
 * itself can set the variable itself.
 *
 * Allowed: a stricter value (`KIT_COOLING_ENFORCE=1`, `KIT_MIN_RELEASE_AGE_DAYS=30`,
 * `KIT_ELEVATED=0`), reading a variable (`echo $KIT_COOLING_ENFORCE`) and `unset`, which puts the
 * default back.
 *
 * Not read: a value above 14 days but below a stricter `[supply_chain] min_release_age_days` in
 * `.kit.toml` (the gate does not load the project's config), and `.kit.toml` itself. `CI=true`
 * also makes kit non-interactive (`environment.ts`, `isNonInteractive`); it is a variable every
 * CI system and many test commands set, so it is not refused here.
 */
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { runsNoKit } from "./install-gate-kit-run.js";
import { nestedBodies } from "./install-gate-shells.js";
import { shellSegments, shellWords, shellWordValue } from "./install-gate-words.js";

/** The cooling period's default, as `triage-cooling.ts` and `update-check.ts` set it. */
const DEFAULT_DAYS = 14;
const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;
const DECLARERS = new Set(["export", "declare", "typeset", "local", "readonly", "set"]);
const KEYWORDS = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "{", "("]);

/** A kit switch read from the environment, the values that weaken it, and what it weakens. */
interface KitSwitch {
  name: string;
  weakens: (value: string) => boolean;
  what: string;
  /** Read by kit alone, so it may stand before one program that is not kit (`runsNoKit`). */
  onlyKit?: true;
}

const oneOf =
  (...values: string[]) =>
  (v: string): boolean =>
    values.includes(v.toLowerCase());

/** The days value that shortens the cooling period below its default. */
function shortensCooling(v: string): boolean {
  const days = v ? Number(v) : Number.NaN;
  return Number.isFinite(days) && days >= 0 && Math.trunc(days) < DEFAULT_DAYS;
}

/** Each switch with the predicate its reader applies; see the PR for file:line. */
export const SWITCHES: readonly KitSwitch[] = [
  {
    name: "KIT_COOLING_ENFORCE",
    weakens: (v) => v === "0",
    what: "kit's cooling period turned off or shortened",
  },
  {
    name: "KIT_MIN_RELEASE_AGE_DAYS",
    weakens: shortensCooling,
    what: "kit's cooling period turned off or shortened",
  },
  // elevation.ts requireElevation: exactly "1" skips the TTY elevation gate.
  { name: "KIT_ELEVATED", weakens: (v) => v === "1", what: "kit's elevation gate skipped" },
  // environment.ts isNonInteractive: "1" or "true" skips every confirmation prompt.
  {
    name: "KIT_NON_INTERACTIVE",
    weakens: oneOf("1", "true"),
    what: "kit's confirmation prompts skipped",
    onlyKit: true,
  },
  // env-switch.ts prodReadAllowed: exactly "1" reads prod-scoped secrets without a switch.
  {
    name: "KIT_PROD_OK",
    weakens: (v) => v === "1",
    what: "prod-scoped secrets read without a switch",
  },
  // guard.ts shim: `[ -z "${KIT_GUARD_BYPASS:-}" ]`, so any non-empty value skips observation.
  { name: "KIT_GUARD_BYPASS", weakens: (v) => v !== "", what: "kit guard's observation skipped" },
  // kit-wrapper.ts: 1/true/yes points ~/.kit/bin/kit, which every hook runs, at a checkout.
  {
    name: "KIT_WRAPPER_ALLOW_DEV",
    weakens: oneOf("1", "true", "yes"),
    what: "the kit every hook runs pinned to a checkout",
  },
  // check.ts, ci.ts, review.ts via envTruthy: a check that could not run passes as a warning.
  {
    name: "KIT_CI_LENIENT",
    weakens: oneOf("1", "true", "yes", "on"),
    what: "a check that could not run passed as a warning",
  },
  // gha-action-advisories.ts, check-dependency-surface.ts: "0" wins over `advisories = true`.
  {
    name: "KIT_ADVISORIES",
    weakens: (v) => v === "0",
    what: "kit's advisory lookups turned off",
    onlyKit: true,
  },
];

/** The switch `name` names, or undefined. Pure. */
function kitSwitch(name: string): KitSwitch | undefined {
  const upper = name.toUpperCase();
  return SWITCHES.find((s) => s.name === upper);
}

/** Whether `value` for `name` weakens one of kit's switches, or cannot be read. Pure. */
export function weakensKitControl(name: string, value: string): boolean {
  const sw = kitSwitch(name);
  if (!sw) return false;
  const v = value.trim();
  return /[$`]/.test(v) || sw.weakens(v);
}

const NAMES = SWITCHES.map((s) => s.name).join("|");
const POWERSHELL = [
  new RegExp(`\\$env:(${NAMES})\\s*=\\s*(\\S+)`, "gi"),
  new RegExp(`set-item\\s+(?:-path\\s+)?['"]?env:(${NAMES})['"]?\\s+(?:-value\\s+)?(\\S+)`, "gi"),
  new RegExp(`setenvironmentvariable\\(\\s*['"](${NAMES})['"]\\s*,\\s*([^,)]+)`, "gi"),
];

/** Whether `value` for `name` weakens the cooling period, or cannot be read. Pure. */
export function weakensCooling(name: string, value: string): boolean {
  const upper = name.toUpperCase();
  if (upper !== "KIT_COOLING_ENFORCE" && upper !== "KIT_MIN_RELEASE_AGE_DAYS") return false;
  return weakensKitControl(upper, value);
}

/** `noKit`: the assignment stands before one program that is not kit. */
function assignmentWeakens(word: string, noKit = false): string | null {
  const m = ASSIGNMENT.exec(word);
  if (!m || !weakensKitControl(m[1]!, m[2]!)) return null;
  return noKit && kitSwitch(m[1]!)?.onlyKit && !/[$`]/.test(m[2]!) ? null : word;
}

/** A weakening assignment among the prefix words, and where the command head is. */
function prefix(words: string[], noKit: boolean): { found: string | null; at: number } {
  let i = 0;
  while (i < words.length && (ASSIGNMENT.test(words[i]!) || KEYWORDS.has(words[i]!))) {
    const found = assignmentWeakens(words[i]!, noKit);
    if (found) return { found, at: i };
    i++;
  }
  return { found: null, at: i };
}

/** What `head` itself sets: `export X=0`, `env X=0`, `setx X 0`. */
function setByHead(head: string, args: string[], noKit: boolean): string | null {
  if (DECLARERS.has(head) || WRAPPERS.has(head))
    return args.map((a) => assignmentWeakens(a, noKit)).find(Boolean) ?? null;
  if (head !== "setx") return null;
  const operands = args.filter((a) => !a.startsWith("/"));
  return weakensKitControl(operands[0] ?? "", operands[1] ?? "")
    ? `setx ${operands.join(" ")}`
    : null;
}

/** Extract the command string passed to `env -S` / `--split-string`. */
function envSplitBody(args: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") return null;
    if (a.startsWith("--split-string=")) return a.slice("--split-string=".length);
    if (a === "--split-string" || /^-[A-Za-z]*S$/.test(a)) return args[i + 1] ?? null;
    if (/^-[A-Za-z]*S.+/.test(a)) return a.replace(/^-[A-Za-z]*S/, "");
    if (!a.startsWith("-")) return null;
  }
  return null;
}

/** A shell's command string, or the command a wrapper runs, read again. */
function nested(head: string, args: string[], depth: number): string | null {
  if (SHELLS.has(head) || head === "eval") {
    const found = args
      .filter((a) => /\s/.test(a))
      .map((a) => inText(a, depth + 1))
      .find(Boolean);
    if (found) return found;
  }
  const split = head === "env" ? envSplitBody(args) : null;
  if (split) {
    const found = inText(split, depth + 1);
    if (found) return found;
  }
  const next = args.findIndex((a) => SHELLS.has(bin(a)) || WRAPPERS.has(bin(a)));
  return WRAPPERS.has(head) && next >= 0 ? inWords(args.slice(next), depth + 1) : null;
}

/** The assignment in one command's words that turns cooling off, or null. */
function inWords(words: string[], depth: number): string | null {
  const first = words.findIndex((w) => !KEYWORDS.has(w));
  const noKit = !words.includes("sudo") && runsNoKit(words.slice(Math.max(0, first)));
  const { found, at } = prefix(words, noKit);
  if (found) return found;
  const head = bin(words[at] ?? "");
  const args = words.slice(at + 1);
  return setByHead(head, args, noKit) ?? (depth >= MAX_DEPTH ? null : nested(head, args, depth));
}

function powershellAssignment(text: string): string | null {
  for (const pattern of POWERSHELL) {
    for (const m of text.matchAll(pattern)) {
      if (weakensKitControl(m[1]!, shellWordValue(m[2]!.replace(/[;)]+$/, "")))) return m[0];
    }
  }
  return null;
}

function inText(text: string, depth: number, closed = false): string | null {
  const ps = powershellAssignment(text);
  if (ps) return ps;
  for (const segment of shellSegments(text)) {
    const words = shellWords(segment)
      .map((w) => shellWordValue(w).replace(/^[({]+|[)}]+$/g, ""))
      .filter(Boolean);
    const found = inWords(words, depth);
    if (found) return found;
  }
  if (closed) return null;
  for (const body of nestedBodies(text)) {
    const found = inText(body, depth + 1, true);
    if (found) return found;
  }
  return null;
}

/** The assignment in `command` that weakens one of kit's switches, or null. Pure. */
export function coolingSwitch(command: string): string | null {
  if (!command || command.length > 100_000) return null;
  return inText(command, 0);
}

/** The switch an assignment the gate found sets: the first table name it holds. */
function switchIn(found: string): KitSwitch | undefined {
  const upper = found.toUpperCase();
  return SWITCHES.find((s) => upper.includes(s.name));
}

/** The gate's refusal, read from the command with data-only here-documents removed, or null. */
export function coolingSwitchRefusal(heredocs: {
  command: string;
  expansions: string[];
}): string | null {
  const found = [heredocs.command, ...heredocs.expansions].map(coolingSwitch).find(Boolean);
  if (!found) return null;
  const named = found.length > 120 ? `${found.slice(0, 117)}...` : found;
  const what = switchIn(found)?.what ?? "kit's cooling period turned off or shortened";
  if (what.startsWith("kit's cooling period")) {
    return (
      `weakens a security control: ${what} (${named}). ` +
      "A release younger than the cooling period is held back until it is old enough; ask the " +
      "person to run it themselves if they mean to (fail-closed)"
    );
  }
  return (
    `weakens a security control: ${what} (${named}). kit reads this switch from the ` +
    "environment for the run it is set in; ask the person to set it themselves if they mean to " +
    "(fail-closed)"
  );
}
