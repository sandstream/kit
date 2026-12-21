/**
 * An agent turning kit's cooling period off through the environment.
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
 * Read where an assignment takes effect: a prefix (`X=0 cmd`), after a wrapper (`env X=0 cmd`,
 * `sudo X=0 cmd`), `export`/`declare`/`typeset`/`local`/`readonly`, cmd's `set X=0` and
 * `setx X 0`, PowerShell's `$env:X = 0`, `Set-Item env:X 0` and
 * `[Environment]::SetEnvironmentVariable('X', '0')`, through `sh -c`, `$(…)` and
 * `powershell -Command`. A value the gate cannot read (`$Y`, a substitution) is refused.
 * Allowed: a stricter value (`KIT_COOLING_ENFORCE=1`, `KIT_MIN_RELEASE_AGE_DAYS=30`), reading a
 * variable (`echo $KIT_COOLING_ENFORCE`) and `unset`, which puts the default back.
 *
 * Not read: a value above 14 days but below a stricter `[supply_chain] min_release_age_days` in
 * `.kit.toml` (the gate does not load the project's config), and `.kit.toml` itself.
 */
import { bin, MAX_DEPTH, SHELLS, WRAPPERS } from "./install-gate-hooks.js";
import { windowsShellBodies } from "./install-gate-shells.js";
import {
  shellSegments,
  shellWords,
  shellWordValue,
  substitutionBodies,
} from "./install-gate-words.js";

/** The cooling period's default, as `triage-cooling.ts` and `update-check.ts` set it. */
const DEFAULT_DAYS = 14;
const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;
const DECLARERS = new Set(["export", "declare", "typeset", "local", "readonly", "set"]);
const KEYWORDS = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "{", "("]);
const NAMES = "KIT_COOLING_ENFORCE|KIT_MIN_RELEASE_AGE_DAYS";
const POWERSHELL = [
  new RegExp(`\\$env:(${NAMES})\\s*=\\s*(\\S+)`, "gi"),
  new RegExp(`set-item\\s+(?:-path\\s+)?['"]?env:(${NAMES})['"]?\\s+(?:-value\\s+)?(\\S+)`, "gi"),
  new RegExp(`setenvironmentvariable\\(\\s*['"](${NAMES})['"]\\s*,\\s*([^,)]+)`, "gi"),
];

/** Whether `value` for `name` weakens the cooling period, or cannot be read. Pure. */
export function weakensCooling(name: string, value: string): boolean {
  const upper = name.toUpperCase();
  if (upper !== "KIT_COOLING_ENFORCE" && upper !== "KIT_MIN_RELEASE_AGE_DAYS") return false;
  const v = value.trim();
  if (/[$`]/.test(v)) return true;
  if (upper === "KIT_COOLING_ENFORCE") return v === "0";
  const days = v ? Number(v) : Number.NaN;
  return Number.isFinite(days) && days >= 0 && Math.trunc(days) < DEFAULT_DAYS;
}

function assignmentWeakens(word: string): string | null {
  const m = ASSIGNMENT.exec(word);
  return m && weakensCooling(m[1]!, m[2]!) ? word : null;
}

/** A weakening assignment among the prefix words, and where the command head is. */
function prefix(words: string[]): { found: string | null; at: number } {
  let i = 0;
  while (i < words.length && (ASSIGNMENT.test(words[i]!) || KEYWORDS.has(words[i]!))) {
    const found = assignmentWeakens(words[i]!);
    if (found) return { found, at: i };
    i++;
  }
  return { found: null, at: i };
}

/** What `head` itself sets: `export X=0`, `env X=0`, `setx X 0`. */
function setByHead(head: string, args: string[]): string | null {
  if (DECLARERS.has(head) || WRAPPERS.has(head))
    return args.map(assignmentWeakens).find(Boolean) ?? null;
  if (head !== "setx") return null;
  const operands = args.filter((a) => !a.startsWith("/"));
  return weakensCooling(operands[0] ?? "", operands[1] ?? "") ? `setx ${operands.join(" ")}` : null;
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
  const next = args.findIndex((a) => SHELLS.has(bin(a)) || WRAPPERS.has(bin(a)));
  return WRAPPERS.has(head) && next >= 0 ? inWords(args.slice(next), depth + 1) : null;
}

/** The assignment in one command's words that turns cooling off, or null. */
function inWords(words: string[], depth: number): string | null {
  const { found, at } = prefix(words);
  if (found) return found;
  const head = bin(words[at] ?? "");
  const args = words.slice(at + 1);
  return setByHead(head, args) ?? (depth >= MAX_DEPTH ? null : nested(head, args, depth));
}

function powershellAssignment(text: string): string | null {
  for (const pattern of POWERSHELL) {
    for (const m of text.matchAll(pattern)) {
      if (weakensCooling(m[1]!, shellWordValue(m[2]!.replace(/[;)]+$/, "")))) return m[0];
    }
  }
  return null;
}

function inText(text: string, depth: number): string | null {
  const ps = powershellAssignment(text);
  if (ps) return ps;
  for (const segment of shellSegments(text)) {
    const words = shellWords(segment)
      .map((w) => shellWordValue(w).replace(/^[({]+|[)}]+$/g, ""))
      .filter(Boolean);
    const found = inWords(words, depth);
    if (found) return found;
  }
  if (depth >= MAX_DEPTH) return null;
  for (const body of [...substitutionBodies(text), ...windowsShellBodies(text)]) {
    const found = inText(body, depth + 1);
    if (found) return found;
  }
  return null;
}

/** The assignment in `command` that turns kit's cooling period off or shortens it, or null. Pure. */
export function coolingSwitch(command: string): string | null {
  if (!command || command.length > 100_000) return null;
  return inText(command, 0);
}

/** The gate's refusal, read from the command with data-only here-documents removed, or null. */
export function coolingSwitchRefusal(heredocs: {
  command: string;
  expansions: string[];
}): string | null {
  const found = [heredocs.command, ...heredocs.expansions].map(coolingSwitch).find(Boolean);
  if (!found) return null;
  const named = found.length > 120 ? `${found.slice(0, 117)}...` : found;
  return (
    `weakens a security control: kit's cooling period turned off or shortened (${named}). ` +
    "A release younger than the cooling period is held back until it is old enough; ask the " +
    "person to run it themselves if they mean to (fail-closed)"
  );
}
