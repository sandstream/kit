/**
 * `kit agent-config --remove`: takes out of this checkout what `kit agent-config` wrote.
 *
 * There was no way back. `--no-install-gate` only skips writing the gates, so a person who tried kit
 * and wanted it gone had to find its lines in up to a dozen files (a first run by a new user,
 * 2026-12-25). This removes, for every harness kit wires:
 *
 *   - each hook whose command is one kit writes, and the groups that leaves empty;
 *   - the managed block in the rules files (`CLAUDE.md`, `AGENTS.md`, …);
 *   - the files that hold nothing but a kit gate (OpenCode, Cline, Kiro, Copilot);
 *   - kit's own allow rules, deny rules and sandbox lines in `.claude/settings.json`;
 *   - the post-checkout git hook, when it is kit's and runs nothing else.
 *
 * A file kit's lines leave empty is deleted. A hook that names a gate but is not one kit writes is
 * left and named. Left on purpose: `.kit.toml`, the audit log (it is the record of what the gates did),
 * the commit hooks (`kit hooks uninstall`), and everything in the home directory.
 *
 * The person decides this, never the agent the gates hold: `trail-guard` refuses the command in every
 * gated tool call, and the command itself refuses in an agent session and without a terminal.
 */
import { existsSync, readdirSync, readFileSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { hasBlock, withoutBlock } from "./agent-block-segments.js";
import {
  AGENT_TARGETS,
  gateMarkerPath,
  KIT_INSTRUCTION,
  READONLY_KIT_PERMISSIONS,
  rulesFileIn,
} from "./agent-config.js";
import { GATE_SUBCOMMANDS } from "./agent-config-hook-liveness.js";
import { CREDENTIAL_PATHS, denyRulesMarkerPath, KIT_DENY_RULES } from "./agent-config-strict.js";
import { codexGateMarkerPath } from "./codex-hook-trust.js";
import { uninstallHooks } from "./hooks.js";
import { isGateLookalike, isKitGateCommand } from "./kit-gate-command.js";
import { portableGateSubcommand } from "./portable-gate.js";

export interface Removal {
  file: string;
  what: string;
  /** Something kit did not write or could not read, so it is still there. */
  left?: true;
}

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const SUBCOMMANDS = [...GATE_SUBCOMMANDS, "hooks context"];
/** One kit call and nothing else, also with a path from another Node or an older install. */
const PLAIN_CALL =
  /^(?:"[^"]*[\\/]node(?:\.exe)?" "[^"]*"|"?[\w$/\\:. -]*\bkit(?:\.cmd)?"?) (?:gate-[a-z]+|hooks context)(?: --format [a-z]+)?$/;

const isKits = (command: unknown): boolean =>
  typeof command === "string" &&
  (SUBCOMMANDS.some((sub) => isKitGateCommand(command, sub)) ||
    portableGateSubcommand(command) !== null ||
    PLAIN_CALL.test(command.trim()));

/** Files whose JSON holds hooks, in the project; the folders hold one file per agent. */
const HOOK_FILES = [
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".gemini/settings.json",
  ".cursor/hooks.json",
  ".agents/hooks.json",
  ".factory/hooks.json",
  ".factory/hooks/hooks.json",
  ".augment/settings.json",
  ".kiro/hooks/kit-install-gate.json",
  ".github/hooks/kit-install-gate.json",
];
const HOOK_FOLDERS = [".amazonq/cli-agents", ".kiro/agents"];
/** Files that hold nothing but a gate. */
const GATE_FILES = [".opencode/plugin/kit-install-gate.js", ".clinerules/hooks/PreToolUse"];

function text(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

/** The command a hook entry runs, in the shape of any harness. */
function commandsOf(entry: Json): unknown[] {
  const action = isObject(entry.action) ? entry.action.command : undefined;
  return [entry.command, entry.bash, action].filter((c) => c !== undefined);
}

interface Pruned {
  value: unknown;
  removed: number;
  lookalikes: number;
}

const total = (items: readonly Pruned[], key: "removed" | "lookalikes") =>
  items.reduce((sum, item) => sum + item[key], 0);

const looksLikeGate = (command: unknown) =>
  GATE_SUBCOMMANDS.some((sub) => isGateLookalike(command, sub));

function pruneObject(value: Json): Pruned {
  const commands = commandsOf(value);
  if (commands.some(isKits)) return { value: undefined, removed: 1, lookalikes: 0 };
  const parts = Object.entries(value).map(([key, child]) => ({ key, ...prune(child) }));
  // Antigravity names each hook: `"kit-install-gate": { "enabled": true, … }` is all kit's.
  const kitsOwn = (p: (typeof parts)[number]) =>
    p.key.startsWith("kit-") && p.removed > 0 && p.lookalikes === 0;
  const kept = parts.filter((p) => p.value !== undefined && !kitsOwn(p));
  const out: Json = Object.fromEntries(kept.map((p) => [p.key, p.value]));
  // `{ matcher, hooks: [] }` runs nothing, and an object with no key left says nothing.
  const empty = kept.length === 0 || ("matcher" in out && !out.hooks);
  return {
    value: kept.length < parts.length && empty ? undefined : out,
    removed: total(parts, "removed"),
    lookalikes: total(parts, "lookalikes") + (commands.some(looksLikeGate) ? 1 : 0),
  };
}

/** `value` without kit's hook entries and without what they leave empty; undefined when nothing is left. */
function prune(value: unknown): Pruned {
  if (isObject(value)) return pruneObject(value);
  if (!Array.isArray(value)) return { value, removed: 0, lookalikes: 0 };
  const items = value.map(prune);
  const kept = items.filter((item) => item.value !== undefined).map((item) => item.value);
  const removed = total(items, "removed");
  const none = removed > 0 && kept.length === 0;
  return { value: none ? undefined : kept, removed, lookalikes: total(items, "lookalikes") };
}

function removeFrom(holder: Json, key: string, mine: readonly string[]): number {
  const list = holder[key];
  if (!Array.isArray(list)) return 0;
  const kept = list.filter((item) => !mine.includes(item as string));
  if (kept.length > 0) holder[key] = kept;
  else if (list.length > 0) delete holder[key];
  return list.length - kept.length;
}

const dropEmpty = (holder: Json, key: string) => {
  if (isObject(holder[key]) && Object.keys(holder[key]).length === 0) delete holder[key];
};

/** Takes kit's permission rules and sandbox lines out of Claude Code's settings. */
function cleanSettings(cwd: string, doc: Json): string[] {
  const said: string[] = [];
  const permissions = isObject(doc.permissions) ? doc.permissions : {};
  const allowed = removeFrom(permissions, "allow", READONLY_KIT_PERMISSIONS);
  if (allowed > 0) said.push(`${allowed} allow rule(s)`);
  // The marker says that kit wrote these here; without it they are the person's own.
  if (existsSync(denyRulesMarkerPath(cwd))) {
    const denied = removeFrom(permissions, "deny", KIT_DENY_RULES);
    if (denied > 0) said.push(`${denied} deny rule(s)`);
    const sandbox = isObject(doc.sandbox) ? doc.sandbox : {};
    const filesystem = isObject(sandbox.filesystem) ? sandbox.filesystem : {};
    if (removeFrom(filesystem, "denyRead", CREDENTIAL_PATHS) > 0 && sandbox.enabled === true) {
      delete sandbox.enabled;
      said.push("the sandbox (turn it on again if you had it on before kit)");
    }
    dropEmpty(sandbox, "filesystem");
    dropEmpty(doc, "sandbox");
  }
  dropEmpty(doc, "permissions");
  return said;
}

/** Writes `next`, or deletes the file and an empty folder when nothing is left. */
function put(path: string, next: string): void {
  if (next.trim() !== "") return writeFileSync(path, next);
  rmSync(path);
  try {
    rmdirSync(dirname(path));
  } catch {
    /* the folder holds something else */
  }
}

function cleanJson(cwd: string, file: string): Removal[] {
  const path = join(cwd, file);
  const before = text(path);
  if (before === null) return [];
  let doc: unknown;
  try {
    doc = JSON.parse(before);
  } catch {
    const holds = GATE_SUBCOMMANDS.some((sub) => before.includes(sub));
    return holds
      ? [{ file, what: "not readable as JSON: take out kit's lines yourself", left: true }]
      : [];
  }
  const { value, removed, lookalikes } = prune(doc);
  const rest = isObject(value) ? value : {};
  const said = removed > 0 ? [`${removed} hook(s)`] : [];
  if (file === ".claude/settings.json") said.push(...cleanSettings(cwd, rest));
  if (said.length > 0) {
    // Kiro's and Copilot's own file is `{ "version": … }` once the hooks are gone.
    const bare = Object.keys(rest).every((key) => key === "version" || key === "$schema");
    put(path, bare ? "" : `${JSON.stringify(rest, null, 2)}\n`);
  }
  return [
    ...(said.length > 0 ? [{ file, what: said.join(", ") }] : []),
    ...(lookalikes > 0
      ? [
          {
            file,
            what: `${lookalikes} hook(s) that name a gate but are not kit's`,
            left: true as const,
          },
        ]
      : []),
  ];
}

/** Codex: the `[[hooks.PreToolUse]]` groups whose every command is kit's. */
function cleanCodex(cwd: string): Removal[] {
  const file = ".codex/config.toml";
  const before = text(join(cwd, file));
  if (before === null) return [];
  // A group runs to the next table that is not one of its own handlers.
  const pieces = before.split(/^(?=\[(?!\[hooks\.\w+\.hooks\]\]))/m);
  const commands = (piece: string) =>
    [...piece.matchAll(/^command\s*=\s*(?:'([^'\n]*)'|"((?:[^"\\\n]|\\.)*)")/gm)].map(
      (m) => m[1] ?? m[2]!.replace(/\\(["\\])/g, "$1"),
    );
  const kits = (piece: string) =>
    /^\[\[hooks\./.test(piece) && commands(piece).length > 0 && commands(piece).every(isKits);
  const kept = pieces.filter((piece) => !kits(piece));
  if (kept.length === pieces.length) return [];
  put(join(cwd, file), kept.join("").replace(/\n+$/, "\n"));
  return [{ file, what: `${pieces.length - kept.length} hook(s)` }];
}

function cleanRules(cwd: string): Removal[] {
  const out: Removal[] = [];
  for (const file of new Set(AGENT_TARGETS.map((t) => rulesFileIn(cwd, t.file)))) {
    const before = text(join(cwd, file));
    if (before === null || !hasBlock(before, [KIT_INSTRUCTION])) continue;
    put(join(cwd, file), withoutBlock(before, [KIT_INSTRUCTION]).replace(/\n{2,}$/, "\n"));
    out.push({ file, what: "the kit block" });
  }
  // kit writes this one line when the block stands in AGENTS.md.
  if (
    text(join(cwd, "CLAUDE.md"))?.trim() === "@AGENTS.md" &&
    !existsSync(join(cwd, "AGENTS.md"))
  ) {
    rmSync(join(cwd, "CLAUDE.md"));
    out.push({ file: "CLAUDE.md", what: "the import of AGENTS.md" });
  }
  return out;
}

function cleanGateFiles(cwd: string): Removal[] {
  return GATE_FILES.flatMap((file) => {
    const before = text(join(cwd, file));
    if (before === null || !before.includes("gate-bash")) return [];
    if (!/kit install-gate|Generated by `?kit/i.test(before))
      return [{ file, what: "names a gate but is not kit's file", left: true as const }];
    put(join(cwd, file), "");
    return [{ file, what: "the gate" }];
  });
}

/** git's post-checkout hook, when kit wrote it for new worktrees and it runs nothing else. */
async function cleanCheckoutHook(cwd: string): Promise<Removal[]> {
  const before = text(join(cwd, ".git", "hooks", "post-checkout"));
  if (!before?.includes("worktree-gates") || !before.includes("# Commands: 1\n")) return [];
  const [result] = await uninstallHooks(["post-checkout"], ".git", cwd);
  const file = ".git/hooks/post-checkout";
  return result?.action === "installed"
    ? [{ file, what: "the hook for new worktrees" }]
    : [{ file, what: result?.detail ?? "not removed", left: true }];
}

/** Takes out what `kit agent-config` wrote under `cwd`, and says what it took and what it left. */
export async function removeAgentConfig(cwd: string): Promise<Removal[]> {
  const folders = HOOK_FOLDERS.flatMap((folder) =>
    existsSync(join(cwd, folder))
      ? readdirSync(join(cwd, folder))
          .filter((name) => name.endsWith(".json"))
          .map((name) => `${folder}/${name}`)
      : [],
  );
  const out = [...HOOK_FILES, ...folders].flatMap((file) => cleanJson(cwd, file));
  out.push(...cleanCodex(cwd), ...cleanGateFiles(cwd), ...cleanRules(cwd));
  out.push(...(await cleanCheckoutHook(cwd)));
  // Without the markers `kit check` no longer expects the gates here.
  const markers = [gateMarkerPath(cwd), denyRulesMarkerPath(cwd), codexGateMarkerPath(cwd)];
  for (const marker of markers) if (existsSync(marker)) put(marker, "");
  return out;
}
