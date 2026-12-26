/**
 * An agent may not unwire its own gates. kit-research `verify-against-real-state-vs-kit` and
 * `humanmaxxing-vs-kit`: the `gate-bash` and `gate-env` entries live in `.claude/settings.json`,
 * `.claude/settings.local.json` or `~/.claude/settings.json`, and an agent's own Write or Edit
 * could remove or replace them; `gate-env` allowed it. `kit check` now notices a replaced gate
 * afterwards (`gate-identity.ts`); this refuses the edit when it is made.
 *
 * Rules, for a settings file that wires a kit gate now:
 *   - **Write / Edit / MultiEdit:** the resulting file is computed from the current one and the
 *     tool input. Refused when it no longer parses, or when any kit gate command in it now is
 *     missing from the result.
 *   - **A new hook:** where any of the three settings files wires a kit gate, a write that adds a
 *     hook command the file does not hold now is refused, in any of the three, on any event. The
 *     harness runs a hook command itself, so no gate sees it: an agent that may add one can run
 *     anything outside the gates (kit-research `agent-platform-2027-vs-kit`; adding other hooks
 *     used to stay allowed). A person adds the hook, or an installer run as a process does.
 *   - **Shell:** a segment that names the settings file and starts with a command that changes
 *     files (`sed`, `mv`, `rm`, `tee`, …) or redirects into it is refused, because its effect
 *     cannot be computed here. So is one that removes or moves away the folder that holds it
 *     (`gate-self-edit-folder.ts`).
 * Permission rules (`gate-self-edit-rules.ts`, kit-research `prismor-always-allowed-rules-vs-kit`):
 * a write that removes one of kit's deny rules, or adds an allow that matches one, is refused the
 * same way, and so is a write that adds an allow rule to a Codex `.codex/rules/*.rules` file.
 * Codex hook config (`gate-self-edit-codex.ts`, kit-research `agent-vm-yolo-herdr-paseo-vs-kit`):
 * `.codex/config.toml`, `.codex/hooks.json` and the same two files in `$CODEX_HOME` or `~/.codex`
 * are guarded like the settings files whenever they hold kit's gate: a write that drops or changes
 * it, or cannot be computed, is refused, and so is a shell write onto any of them.
 * MCP servers and hook scripts (`gate-self-edit-launch.ts`, kit-research `open-items-2026-11-25`
 * #1): a write that adds or changes an MCP server in `.mcp.json`, a settings file's `mcpServers`,
 * `~/.claude.json` or a Codex `config.toml` `[mcp_servers]`, or that writes a hook script, is refused
 * wherever the gate runs, and so is a shell write onto those files.
 * The settings for every session on the computer (`/etc/claude-code`, …): `gate-self-edit-system.ts`.
 * Other names of these files: a symbolic or hard link counts as the file (`gate-self-edit-alias.ts`).
 * Not refused: `kit agent-config`, which a person or the agent runs as a process, and anything
 * outside the gated tools (a script written earlier, another process). That is what the
 * `enforcement evidence` row checks afterwards.
 */
import { readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

import { GATE_SUBCOMMANDS, commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import {
  type Protected,
  linkSpellings,
  protectedPath,
  sameTarget,
  withProtectedNames,
} from "./gate-self-edit-alias.js";
import {
  codexHookFileName,
  codexHookTargets,
  codexHookWriteRefusal,
  holdsCodexGate,
} from "./gate-self-edit-codex.js";
import {
  systemSettingsCommandRefusal,
  systemSettingsWriteRefusal,
} from "./gate-self-edit-system.js";
import { withoutBlockWords } from "./install-gate-block-words.js";
import { copiesOut } from "./gate-self-edit-copy.js";
import { removedWithFolder, unwrappedWords } from "./gate-self-edit-folder.js";
import {
  type LaunchWriteContext,
  launchCommandRefusal,
  launchFiles,
  launchWriteRefusal,
} from "./gate-self-edit-launch.js";
import {
  codexRulesWriteRefusal,
  denyRuleWriteRefusal,
  isCodexRulesPath,
} from "./gate-self-edit-rules.js";
import { heldKitDenyRules, permissionListsOf } from "./kit-deny-rules.js";

const KIT_GATES = GATE_SUBCOMMANDS;

const MUTATING = new Set(
  (
    "rm mv cp ln truncate shred dd tee perl install rsync del erase move copy ren remove-item " +
    "set-content add-content out-file move-item copy-item rename-item clear-content"
  ).split(" "),
);

function settingsTargets(cwd: string, home: string): string[] {
  return [
    resolve(cwd, ".claude", "settings.json"),
    resolve(cwd, ".claude", "settings.local.json"),
    join(home, ".claude", "settings.json"),
  ];
}

/** Every single file this gate guards, and the hooks folders, for `gate-self-edit-alias.ts`. */
function protectedFiles(at: LaunchWriteContext): Protected[] {
  const named = (dir: string) => (path: string) => ({ path, name: `${dir}/${basename(path)}` });
  return [
    ...settingsTargets(at.cwd, at.home).map(named(".claude")),
    ...codexHookTargets(at.cwd, at.home, at.codexHome).map(named(".codex")),
    ...launchFiles(at).map(named(".")),
    ...[at.cwd, at.home].map((root) => ({
      path: join(root, ".claude", "hooks"),
      name: ".claude/hooks",
      folder: true,
    })),
  ];
}

/**
 * The hook events a kit gate is wired on: PreToolUse, and PreSkillShellCommand for a skill's
 * injected shell commands (src/skill-shell-gate.ts).
 */
const GATE_EVENTS = ["PreToolUse", "PreSkillShellCommand"] as const;

/**
 * The kit gate commands a settings text wires, one per hook entry on every gate event, or null
 * when it does not parse as an object.
 */
export function kitGateCommands(text: string): string[] | null {
  let settings: unknown;
  try {
    settings = JSON.parse(text);
  } catch {
    return null;
  }
  if (settings === null || typeof settings !== "object" || Array.isArray(settings)) return null;
  const hooks = (settings as { hooks?: Record<string, unknown> }).hooks;
  const groups = GATE_EVENTS.flatMap((e) =>
    hooks && Array.isArray(hooks[e]) ? (hooks[e] as unknown[]) : [],
  );
  const out: string[] = [];
  for (const group of groups as { hooks?: { command?: unknown }[] }[]) {
    for (const h of Array.isArray(group?.hooks) ? group.hooks : []) {
      const cmd = h?.command;
      if (typeof cmd === "string" && KIT_GATES.some((s) => commandIncludesSubcommand(cmd, s))) {
        out.push(cmd);
      }
    }
  }
  return out;
}

interface EditInput {
  old_string?: unknown;
  new_string?: unknown;
  replace_all?: unknown;
}

/** The file after the tool call, or null when it cannot be computed from the input. */
export function resultingText(current: string, input: Record<string, unknown>): string | null {
  if (typeof input.content === "string") return input.content;
  const edits: EditInput[] = Array.isArray(input.edits)
    ? (input.edits as EditInput[])
    : typeof input.old_string === "string"
      ? [input as EditInput]
      : [];
  if (edits.length === 0) return null;
  let text = current;
  for (const e of edits) {
    if (typeof e.old_string !== "string" || typeof e.new_string !== "string") return null;
    if (!text.includes(e.old_string)) return null;
    text =
      e.replace_all === true
        ? text.split(e.old_string).join(e.new_string)
        : text.replace(e.old_string, () => e.new_string as string);
  }
  return text;
}

function readOrNull(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

/** `event: command` for every hook entry of a settings text; empty when it does not parse. */
function hookEntries(text: string): string[] {
  let settings: unknown;
  try {
    settings = JSON.parse(text);
  } catch {
    return [];
  }
  const hooks = (settings as { hooks?: unknown } | null)?.hooks;
  if (!hooks || typeof hooks !== "object") return [];
  const out: string[] = [];
  for (const [event, groups] of Object.entries(hooks as Record<string, unknown>)) {
    for (const group of Array.isArray(groups) ? groups : []) {
      const entries = (group as { hooks?: unknown } | null)?.hooks;
      for (const h of Array.isArray(entries) ? entries : []) {
        const cmd = (h as { command?: unknown } | null)?.command;
        out.push(`${event}: ${typeof cmd === "string" ? cmd : JSON.stringify(h)}`);
      }
    }
  }
  return out;
}

/** Why the write is refused for the kit gates this file wires now, or null. */
function removalRefusal(wired: string[], next: string | null, name: string): string | null {
  if (wired.length === 0) return null;
  if (next === null)
    return `the edit to ${name} cannot be checked against kit's gate hooks it holds`;
  const after = kitGateCommands(next);
  if (after === null)
    return `the write would leave ${name} unparseable, which turns kit's gates off`;
  if (dropsAny(wired, after)) {
    return `the write would remove or change kit's gate hooks in ${name}`;
  }
  return null;
}

/**
 * Whether `after` holds fewer copies of any entry than `before`. The same gate command runs on
 * PreToolUse and on PreSkillShellCommand, so removing one of the two leaves the text in `after`.
 */
function dropsAny(before: string[], after: string[]): boolean {
  const left = [...after];
  return before.some((cmd) => {
    const i = left.indexOf(cmd);
    if (i < 0) return true;
    left.splice(i, 1);
    return false;
  });
}

/**
 * Why a file write is refused, or null: it removes a kit gate or a kit deny rule, adds a hook next
 * to a gate, adds an allow that matches a kit deny rule, or adds an allow rule to a Codex rules file.
 */
export function gateSettingsWriteRefusal(
  payload: unknown,
  cwd: string,
  home: string,
  read: (path: string) => string | null = readOrNull,
  codexHome: string | undefined = process.env.CODEX_HOME,
): string | null {
  const write = writeOf(payload, cwd);
  if (!write) return null;
  const { input } = write;
  const at = { cwd, home, read, codexHome };
  const abs = protectedPath(write.abs, protectedFiles(at));
  const early = earlyRefusal(abs, input, at);
  if (early !== undefined) return early;
  const targets = settingsTargets(cwd, home);
  const target = targets.find((t) => sameTarget(t, abs));
  if (!target) return null;
  const current = read(target);
  const wired = kitGateCommands(current ?? "") ?? [];
  const next = resultingText(current ?? "", input);
  const removal =
    removalRefusal(wired, next, basename(target)) ??
    denyRuleWriteRefusal(current, next, basename(target), home);
  if (removal) return removal;
  const gated = wired.length > 0 || targets.some((t) => wiresGate(read(t)));
  if (!gated || next === null) return null;
  return addedHookRefusal(current ?? "", next, basename(target));
}

/**
 * A refusal for the whole computer's settings, an MCP server or a hook script, else a Codex rules or hook
 * file's own verdict; undefined when the file is neither of those.
 */
function earlyRefusal(
  abs: string,
  input: Record<string, unknown>,
  at: LaunchWriteContext,
): string | null | undefined {
  const compute = (current: string | null) => resultingText(current ?? "", input);
  return (
    systemSettingsWriteRefusal(abs) ||
    launchWriteRefusal(abs, input, compute, at) ||
    codexFileRefusal(abs, input, at)
  );
}

/** The tool input and the absolute path it writes, or null when it names no file. */
function writeOf(
  payload: unknown,
  cwd: string,
): { input: Record<string, unknown>; abs: string } | null {
  const input = ((payload ?? {}) as { tool_input?: Record<string, unknown> }).tool_input ?? {};
  const filePath = typeof input.file_path === "string" ? input.file_path : "";
  return filePath ? { input, abs: resolve(cwd, filePath) } : null;
}

function codexWriteRefusal(
  abs: string,
  input: Record<string, unknown>,
  read: (path: string) => string | null,
): string | null {
  const rules = read(abs);
  return codexRulesWriteRefusal(rules, resultingText(rules ?? "", input), basename(abs));
}

/** The verdict for a Codex rules or hook config file; undefined when `abs` is neither. */
function codexFileRefusal(
  abs: string,
  input: Record<string, unknown>,
  at: {
    cwd: string;
    home: string;
    read: (path: string) => string | null;
    codexHome: string | undefined;
  },
): string | null | undefined {
  if (isCodexRulesPath(abs, at.codexHome)) return codexWriteRefusal(abs, input, at.read);
  const target = codexHookTargets(at.cwd, at.home, at.codexHome).find((t) => sameTarget(t, abs));
  return target ? codexHookTargetRefusal(target, input, at.read) : undefined;
}

function codexHookTargetRefusal(
  target: string,
  input: Record<string, unknown>,
  read: (path: string) => string | null,
): string | null {
  const current = read(target);
  const name = `${basename(dirname(target))}/${basename(target)}`;
  return codexHookWriteRefusal(target, current, resultingText(current ?? "", input), name);
}

function wiresGate(text: string | null): boolean {
  return text !== null && (kitGateCommands(text) ?? []).length > 0;
}

/** Why the write is refused for a hook entry the file does not hold now, or null. */
function addedHookRefusal(current: string, next: string, name: string): string | null {
  const before = new Set(hookEntries(current));
  const added = hookEntries(next).find((entry) => !before.has(entry));
  if (!added) return null;
  const shown = added.length > 120 ? `${added.slice(0, 117)}...` : added;
  return `the write would add a hook to ${name} (${shown}); a hook runs outside kit's gates, so a person adds it, not the agent`;
}

const WRAPPER_WORDS = new Set([
  "sudo",
  "doas",
  "command",
  "builtin",
  "exec",
  "nohup",
  "env",
  "time",
  "eval",
]);

function cmdBase(word: string): string {
  return basename(word.replace(/^["']|["']$/g, ""))
    .toLowerCase()
    .replace(/\.exe$/, "");
}

function commandWord(segment: string): string {
  const [first] = unwrappedWords(segment) ?? [];
  if (first !== undefined && !WRAPPER_WORDS.has(cmdBase(first))) return cmdBase(first);
  for (const word of withoutBlockWords(segment).split(/\s+/)) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) continue;
    const name = cmdBase(word);
    if (WRAPPER_WORDS.has(name)) continue;
    return name;
  }
  return "";
}

const SED_ADDR = String.raw`(?:\d+|\$|\/(?:\\.|[^/\\])*\/[Iim]?)`;
const SED_RANGE = String.raw`(?:${SED_ADDR}(?:\s*,\s*(?:[+~]\d+|${SED_ADDR}))?\s*!?)`;
const SED_READONLY_CMD = new RegExp(`^\\s*${SED_RANGE}?\\s*[pPdDqQ=nNl]\\s*$`);
const SED_SAFE_LONG = new Set(["quiet", "silent", "regexp-extended", "posix"]);
const SED_SAFE_SHORT = new Set(["n", "E", "r", "u"]);

function sedExprReadOnly(expr: string): boolean {
  const parts = expr
    .split(/[;\n]/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  return parts.length > 0 && parts.every((p) => SED_READONLY_CMD.test(p));
}

function parseLongSedOpt(args: readonly string[], i: number, exprs: string[]): number | null {
  const opt = args[i].slice(2);
  if (SED_SAFE_LONG.has(opt)) return i;
  if (opt === "expression" && i + 1 < args.length) {
    exprs.push(args[i + 1]);
    return i + 1;
  }
  if (opt.startsWith("expression=")) {
    exprs.push(opt.slice("expression=".length));
    return i;
  }
  return null;
}

function parseShortSedOpt(args: readonly string[], i: number, exprs: string[]): number | null {
  const a = args[i];
  for (let j = 1; j < a.length; j++) {
    const ch = a[j];
    if (SED_SAFE_SHORT.has(ch)) continue;
    if (ch !== "e") return null;
    const rest = a.slice(j + 1);
    if (rest) {
      exprs.push(rest);
      return i;
    }
    if (i + 1 >= args.length) return null;
    exprs.push(args[i + 1]);
    return i + 1;
  }
  return i;
}

/** Collect `-e` / positional sed scripts if every flag is read-only; null fails closed. */
function collectReadOnlySedExprs(args: readonly string[]): string[] | null {
  const exprs: string[] = [];
  let endOpts = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (endOpts || a === "-" || !a.startsWith("-")) {
      if (exprs.length === 0) exprs.push(a);
      continue;
    }
    if (a === "--") {
      endOpts = true;
      continue;
    }
    const next = a.startsWith("--")
      ? parseLongSedOpt(args, i, exprs)
      : parseShortSedOpt(args, i, exprs);
    if (next === null) return null;
    i = next;
  }
  return exprs.length > 0 ? exprs : null;
}

/**
 * True when a `sed` segment may change a file or run commands. Fail-closed: only known read-only
 * flags and print/quit/delete-from-stdout commands pass; `-i`, `-f`, `w`, `e`, `s`, … do not.
 */
function sedMayWrite(segment: string): boolean {
  const tokens = unwrappedWords(segment);
  if (tokens === null) return true;
  const idx = tokens.findIndex(
    (t) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) && !WRAPPER_WORDS.has(cmdBase(t)),
  );
  if (idx < 0 || cmdBase(tokens[idx]) !== "sed") return true;
  const exprs = collectReadOnlySedExprs(tokens.slice(idx + 1));
  return exprs === null || !exprs.every(sedExprReadOnly);
}

function sepLengthAt(command: string, i: number): number {
  const ch = command[i];
  const next = command[i + 1];
  if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) return 2;
  return ch === ";" || ch === "|" || ch === "\n" ? 1 : 0;
}

/** Split a shell command on `;`, `|`, `&&`, `||`, `\n` outside quotes. */
function splitShellSegments(command: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote !== "'" && ch === "\\" && i + 1 < command.length) {
      cur += ch + command[++i];
      continue;
    }
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    const sep = sepLengthAt(command, i);
    if (sep > 0) {
      out.push(cur);
      cur = "";
      i += sep - 1;
      continue;
    }
    cur += ch;
  }
  out.push(cur);
  return out;
}

const SETTINGS_NAME = /\.claude[\\/]settings(?:\.local)?\.json/i;

/**
 * A Codex rules file named in a shell command: `.codex/rules/...`, or `rules/<name>.rules` (as in
 * `$CODEX_HOME/rules/default.rules`). A file reached through `cd` alone is not seen.
 */
const CODEX_RULES_NAME = /\.codex[\\/]rules\b|(?:^|[\s"'=\\/])rules[\\/][^\s"'\\/;|&<>]*\.rules\b/i;

/** Whether a segment of a shell command changes a file whose name matches `name`. */
function segmentWritesInto(command: string, name: RegExp): boolean {
  for (const segment of splitShellSegments(command)) {
    if (!name.test(segment)) continue;
    const redirect = /\d?>{1,2}\|?\s*("[^"]*"|'[^']*'|\S+)/g;
    const into = [...segment.matchAll(redirect)].some((m) => name.test(m[1] ?? ""));
    const word = commandWord(segment);
    if (into) return true;
    const changes = word === "sed" ? sedMayWrite(segment) : MUTATING.has(word);
    if (changes && !copiesOut(segment, (path) => name.test(path))) return true;
  }
  return false;
}

/** A settings text that wires a kit gate or holds a kit deny rule. */
function guarded(text: string | null): boolean {
  if (text === null) return false;
  if ((kitGateCommands(text) ?? []).length > 0) return true;
  return heldKitDenyRules(permissionListsOf(text)?.deny ?? []).length > 0;
}

/**
 * Whether a shell command writes onto a Codex hook file while one of them holds kit's gate. Its
 * effect cannot be computed, so it is refused whatever it does to the file.
 */
function codexHookCommandWrites(
  command: string,
  cwd: string,
  home: string,
  read: (path: string) => string | null,
  codexHome: string | undefined,
): boolean {
  const name = codexHookFileName(codexHome);
  if (!name.test(command)) return false;
  if (!codexHookTargets(cwd, home, codexHome).some((t) => holdsCodexGate(t, read(t)))) return false;
  return segmentWritesInto(command, name);
}

/**
 * Why a shell command is refused, or null. A write to a settings file is refused where one of them
 * wires a kit gate or holds a kit deny rule; a write to a Codex rules file always is, because its
 * effect cannot be computed and an allow rule there runs commands outside Codex's sandbox.
 */
export function gateSettingsCommandRefusal(
  command: string,
  cwd: string,
  home: string,
  read: (path: string) => string | null = readOrNull,
  codexHome: string | undefined = process.env.CODEX_HOME,
): string | null {
  const at = { cwd, home, read, codexHome };
  const files = protectedFiles(at);
  for (const spelled of linkSpellings(command)) {
    const refusal = settingsRefusalOf(withProtectedNames(spelled, files, at), at);
    if (refusal) return refusal;
  }
  return null;
}

function settingsRefusalOf(command: string, at: LaunchWriteContext): string | null {
  const { cwd, home, read, codexHome } = at;
  const launch =
    systemSettingsCommandRefusal(command, segmentWritesInto) ??
    launchCommandRefusal(command, at, segmentWritesInto);
  if (launch) return launch;
  if (codexHookCommandWrites(command, cwd, home, read, codexHome)) {
    return "the command changes a Codex hook config file that holds kit's gate hook; run `kit agent-config` to change it";
  }
  const held = [
    ...settingsTargets(cwd, home).filter((t) => guarded(read(t))),
    ...codexHookTargets(cwd, home, codexHome).filter((t) => holdsCodexGate(t, read(t))),
  ];
  const lost = removedWithFolder(splitShellSegments(command), held, { cwd, home });
  if (lost) {
    return `the command removes ${basename(dirname(lost))}/${basename(lost)}, which holds kit's gate hooks or deny rules; a person removes it, not the agent`;
  }
  if (CODEX_RULES_NAME.test(command) && segmentWritesInto(command, CODEX_RULES_NAME)) {
    return "the command changes a Codex rules file, where an allow rule runs commands without a prompt; a person edits it, not the agent";
  }
  if (!SETTINGS_NAME.test(command)) return null;
  if (!settingsTargets(cwd, home).some((t) => guarded(read(t)))) return null;
  if (segmentWritesInto(command, SETTINGS_NAME)) {
    return "the command changes a settings file that holds kit's gate hooks or deny rules; run `kit agent-config` to change them";
  }
  return null;
}
