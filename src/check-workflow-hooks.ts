/**
 * The `workflow guard hooks` row of `kit check`: are the hooks this project's workflow depends on
 * still registered?
 *
 * kit-research `aidlc-workflows-vs-kit`: a workflow such as AI-DLC enforces its stages through
 * hooks in the harness settings. When its guard was removed, kit reported nothing, because kit
 * only knew its own hooks. The project now names them in `.kit.toml`:
 *
 *   [workflow]
 *   name = "ai-dlc"
 *   hooks = ["guard-tool-call", "record-human-turn"]
 *   harnesses = ["Claude Code", "Codex"]   # optional
 *
 * Each entry is a word of the hook's command: a script's file name or the hook's own name. It
 * counts only as a whole word, so `guard.ts` is not found in `old-guard.ts`. With `harnesses`,
 * each named harness must run every hook; without it, some project hook file must.
 *
 * kit reads which hooks are registered. It does not run them, judge them or know the workflow's
 * stages (ADR-0004), and it does not see a hook narrowed by its matcher. Hook files in the home
 * directory are not read: they are the person's, not the project's.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { WorkflowSection } from "./config-agent-schema.js";
import type { SecurityCheckResult } from "./security-types.js";
import { harnessPaths } from "./utils/harness-paths.js";

const NAME = "workflow guard hooks";
const BASE = { category: "governance", name: NAME } as const;

/** The harnesses whose project hook files kit can read, in the table's order. */
export const HOOK_HARNESSES: readonly string[] = [
  ...new Set(harnessPaths({ surface: "hooks", base: "project" }).map((h) => h.harness)),
];

/** What one harness runs in this project, over all its project hook files. */
interface HarnessHooks {
  commands: string[];
  files: string[];
  /** Files that could not be read as JSON, or that switch every hook off. */
  problems: string[];
}

/** Keys that hold what a hook runs: `command` everywhere, `bash` and `powershell` in Copilot. */
const COMMAND_KEYS = new Set(["command", "bash", "powershell"]);

/** Every command string below `node`, with a hook's separate `args` joined to its command. */
function commandsIn(node: unknown): string[] {
  if (Array.isArray(node)) return node.flatMap(commandsIn);
  if (node === null || typeof node !== "object") return [];
  const entries = Object.entries(node);
  const args = entries.find(([key]) => key === "args")?.[1];
  const tail = Array.isArray(args) ? ` ${args.join(" ")}` : "";
  return entries.flatMap(([key, value]) =>
    typeof value === "string"
      ? COMMAND_KEYS.has(key)
        ? [value + tail]
        : []
      : key === "args"
        ? []
        : commandsIn(value),
  );
}

function hookFiles(root: string, parts: readonly string[], shape: "dir" | "file"): string[] {
  const rel = parts.join("/");
  if (!existsSync(join(root, ...parts))) return [];
  if (shape === "file") return [rel];
  if (!statSync(join(root, ...parts)).isDirectory()) return [];
  return readdirSync(join(root, ...parts))
    .filter((n) => n.endsWith(".json"))
    .sort()
    .map((n) => `${rel}/${n}`);
}

function readInto(root: string, file: string, found: HarnessHooks): void {
  found.files.push(file);
  try {
    const json: unknown = JSON.parse(
      readFileSync(join(root, ...file.split("/")), "utf8").replace(/^\uFEFF/, ""),
    );
    const top = (json ?? {}) as { hooks?: unknown; disableAllHooks?: unknown };
    if (top.disableAllHooks === true) found.problems.push(`${file} sets disableAllHooks`);
    found.commands.push(...commandsIn(top.hooks));
  } catch {
    found.problems.push(`${file} could not be read as JSON`);
  }
}

function hooksOf(root: string, harness: string): HarnessHooks {
  const found: HarnessHooks = { commands: [], files: [], problems: [] };
  for (const h of harnessPaths({ surface: "hooks", base: "project" })) {
    if (h.harness !== harness) continue;
    for (const file of hookFiles(root, h.parts, h.shape)) readInto(root, file, found);
  }
  return found;
}

/** `word` in `command` with no name character on either side. */
function names(command: string, word: string): boolean {
  const edge = (c: string | undefined): boolean => c === undefined || !/[\w.-]/.test(c);
  for (let i = command.indexOf(word); i !== -1; i = command.indexOf(word, i + 1)) {
    if (edge(command[i - 1]) && edge(command[i + word.length])) return true;
  }
  return false;
}

/** The hooks a harness runs none of; every one when its hooks are off or its file is unreadable. */
const missingFrom = (h: HarnessHooks, hooks: string[]): string[] =>
  h.problems.length ? hooks : hooks.filter((w) => !h.commands.some((c) => names(c, w)));

/** One sentence per harness that lacks a hook it must run. */
function gapsPerHarness(root: string, harnesses: string[], hooks: string[]): string[] {
  return harnesses.flatMap((harness) => {
    if (!HOOK_HARNESSES.includes(harness))
      return [`${harness}: kit reads no project hook file for it (${HOOK_HARNESSES.join(", ")})`];
    const h = hooksOf(root, harness);
    const missing = missingFrom(h, hooks);
    if (missing.length === 0) return [];
    const where = h.problems.join(", ") || h.files.join(", ") || "it has no project hook file";
    return [`${harness} does not run ${missing.join(", ")} (${where})`];
  });
}

/** Without `harnesses`: the hooks no harness runs, and the harnesses that run at least one. */
function gapsAnywhere(root: string, hooks: string[]): { gaps: string[]; found: string[] } {
  const all = HOOK_HARNESSES.map((harness) => ({ harness, h: hooksOf(root, harness) }));
  const missing = hooks.filter((w) => all.every(({ h }) => missingFrom(h, [w]).length > 0));
  const problems = all.flatMap(({ h }) => h.problems);
  const note = problems.length ? ` (${problems.join(", ")})` : "";
  return {
    gaps: missing.length ? [`no project hook file runs ${missing.join(", ")}${note}`] : [],
    found: all.filter(({ h }) => missingFrom(h, hooks).length < hooks.length).map((a) => a.harness),
  };
}

/** `[workflow]` from `.kit.toml`; null when unset, and `"unreadable"` when the config is broken. */
async function configured(root: string): Promise<WorkflowSection | null | "unreadable"> {
  const path = resolve(root, ".kit.toml");
  if (!existsSync(path)) return null;
  try {
    const { loadConfig } = await import("./config.js");
    return (await loadConfig(path)).workflow ?? null;
  } catch {
    return "unreadable";
  }
}

/** The row. `declared` is `[workflow]`; left undefined it is read from `.kit.toml`. */
export async function checkWorkflowHooks(
  root: string = process.cwd(),
  declared?: WorkflowSection | null,
): Promise<SecurityCheckResult> {
  const section = declared === undefined ? await configured(root) : declared;
  if (section === "unreadable")
    return { ...BASE, status: "warn", detail: ".kit.toml does not load, so [workflow] is unread" };
  if (!section) return { ...BASE, status: "skip", detail: "no [workflow] declared in .kit.toml" };
  const { name, hooks, harnesses } = section;
  const anywhere = harnesses ? null : gapsAnywhere(root, hooks);
  const gaps = anywhere ? anywhere.gaps : gapsPerHarness(root, harnesses!, hooks);
  if (gaps.length === 0) {
    const where = (anywhere?.found ?? harnesses!).join(", ");
    return { ...BASE, status: "pass", detail: `${name}: ${hooks.length} hook(s) run in ${where}` };
  }
  return {
    ...BASE,
    status: "fail",
    severity: "high",
    hasFindings: true,
    detail: `${name}: ${gaps.join("; ")}`,
    suggestion: `Register the hook again (${name}'s installer writes it), or remove it from [workflow] hooks in .kit.toml if the workflow no longer uses it.`,
  };
}
