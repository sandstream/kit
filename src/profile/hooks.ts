import { createHash } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { basename, isAbsolute, join, resolve } from "node:path";
import { shellWords } from "../install-gate-words.js";
import { readRegularFileDigest } from "../regular-file-digest.js";
import { readRegularFileBytesIfPresent } from "../upstream-safe-read.js";
import { parseJsonObject } from "../utils/json-object.js";
import { sameIdentity } from "../utils/same-file.js";
import type { ProfileHookComponent } from "./schema.js";

const SETTINGS = ".claude/settings.json";
const LIMIT_BYTES = 8 * 1024 * 1024;
const SCRIPT = /\.(m?js|cjs|ts|mts|sh|bash|zsh|py|rb|ps1)$/i;
const INTERPRETERS = new Set([
  "node",
  "node.exe",
  "bun",
  "python",
  "python3",
  "ruby",
  "sh",
  "bash",
  "zsh",
  "pwsh",
  "powershell",
]);
const PROJECT_PREFIX = /^\$(?:CLAUDE_PROJECT_DIR|\{CLAUDE_PROJECT_DIR\})\//;
const KIT_PATH = /^\$(?:HOME|\{HOME\})\/\.kit\/bin\/kit$/;

interface HookObservation {
  hooks: ProfileHookComponent[];
  issues: string[];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(_key: string, value: unknown): unknown {
  if (typeof value === "number" && !Number.isFinite(value)) throw new Error("invalid hook number");
  if (!isObject(value)) return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, value[key]]),
  );
}

function hash(value: unknown): string {
  return createHash("sha256").update(JSON.stringify(value, canonical)).digest("hex");
}

function literalWord(raw: string, first: boolean): string {
  const quoted = /^(?:"([^"]*)"|'([^']*)')$/.exec(raw);
  const word = quoted ? (quoted[1] ?? quoted[2]) : raw;
  if (first && quoted?.[1] && KIT_PATH.test(word)) return "kit";
  const local = quoted?.[2] === undefined ? word.replace(PROJECT_PREFIX, "./") : word;
  if (/[\x00-\x1f\x7f"'\u0060$&;|<>()[\]{}*?~#%\\]/.test(local)) {
    throw new Error("unsupported hook command");
  }
  return local;
}

/** Resolve literal direct scripts and simple interpreter invocations. Do not resolve PATH. */
function scriptPath(command: string): { path: string; direct: boolean } | undefined {
  if (/[\x00-\x1f\x7f]/.test(command)) throw new Error("unsupported hook command");
  const words = shellWords(command).map((word, index) => literalWord(word, index === 0));
  const [tool, operand] = words;
  if (!tool) throw new Error("empty hook command");
  const launcher = isAbsolute(tool) ? basename(tool) : tool;
  if (INTERPRETERS.has(launcher)) {
    if (!operand || operand.startsWith("-") || !SCRIPT.test(operand)) {
      throw new Error("unsupported script invocation");
    }
    return { path: operand, direct: false };
  }
  if (tool.includes("/") || SCRIPT.test(tool)) {
    if (!SCRIPT.test(tool)) throw new Error("unsupported hook script type");
    return { path: tool, direct: true };
  }
  if (!/^[\w.-]+$/.test(tool)) throw new Error("unsupported hook launcher");
  return undefined;
}

function projectScriptDigest(root: string, script: string, direct: boolean): string {
  const parts = script.replace(/^\.\//, "").split("/");
  if (parts.some((part) => !part || part === "." || part === ".." || part.includes(":"))) {
    throw new Error("hook script must be project-relative");
  }
  const file = parts.pop()!;
  let parent = realpathSync(root);
  const directories: { path: string; stat: ReturnType<typeof statDirectory> }[] = [];
  for (const part of parts) {
    parent = join(parent, part);
    directories.push({ path: parent, stat: statDirectory(parent) });
  }
  const path = join(parent, file);
  const stat = lstatSync(path, { bigint: true });
  const { sha256, executable } = readRegularFileDigest(path, stat, LIMIT_BYTES);
  for (const directory of directories) {
    if (!sameIdentity(directory.stat, statDirectory(directory.path))) {
      throw new Error("hook script directory changed");
    }
  }
  return hash(["kit-profile-hook-file-v1", script, sha256, direct ? executable : null]);
}

function statDirectory(path: string) {
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isDirectory()) throw new Error("unsupported hook script directory");
  return stat;
}

function observeHook(
  root: string,
  name: string,
  group: Record<string, unknown>,
  row: unknown,
  switches: readonly unknown[],
): ProfileHookComponent {
  if (!isObject(row) || row.type !== "command" || typeof row.command !== "string") {
    throw new Error("unsupported hook definition");
  }
  const script = scriptPath(row.command);
  const version = script ? projectScriptDigest(root, script.path, script.direct) : undefined;
  return {
    name,
    definition_sha256: hash(["kit-profile-hook-definition-v1", name, switches, group, row]),
    ...(version === undefined ? {} : { version }),
  };
}

function observeEvent(
  root: string,
  event: string,
  groups: unknown,
  switches: readonly unknown[],
  result: HookObservation,
): void {
  if (!/^[a-zA-Z][a-zA-Z0-9_]{0,79}$/.test(event) || !Array.isArray(groups)) {
    throw new Error("invalid hook event");
  }
  for (const [index, value] of groups.entries()) {
    if (!isObject(value) || !Array.isArray(value.hooks)) throw new Error("invalid hook group");
    const { hooks, ...group } = value;
    if (group.matcher !== undefined && typeof group.matcher !== "string") {
      throw new Error("invalid hook matcher");
    }
    for (const [row, definition] of hooks.entries()) {
      const name = `${event}[${index + 1}.${row + 1}]`;
      try {
        result.hooks.push(observeHook(root, name, group, definition, switches));
      } catch {
        result.hooks.push({ name });
        result.issues.push(`${SETTINGS} (${name})`);
      }
    }
  }
}

function observeSettings(bytes: Uint8Array, root: string): HookObservation {
  const parsed = parseJsonObject(bytes, LIMIT_BYTES);
  if ("issues" in parsed) throw new Error("invalid hook JSON");
  const { hooks, disableAllHooks, allowManagedHooksOnly } = parsed.value;
  const switches = [disableAllHooks, allowManagedHooksOnly];
  if (switches.some((value) => value !== undefined && typeof value !== "boolean")) {
    throw new Error("invalid hook switch");
  }
  const result: HookObservation = { hooks: [], issues: [] };
  if (hooks === undefined) return result;
  if (!isObject(hooks)) throw new Error("invalid hook map");
  for (const event of Object.keys(hooks).sort()) {
    observeEvent(root, event, hooks[event], switches, result);
  }
  return result;
}

function statIfPresent(path: string) {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

/** Static project hooks only. Reports failed observation without exposing config or command text. */
export function discoverHooks(cwd: string): HookObservation {
  try {
    const root = resolve(cwd);
    const directory = statIfPresent(join(root, ".claude"));
    if (!directory) return { hooks: [], issues: [] };
    if (!directory.isDirectory()) throw new Error("invalid hook settings directory");
    const path = join(root, SETTINGS);
    const stat = statIfPresent(path);
    if (!stat) return { hooks: [], issues: [] };
    if (!stat.isFile()) throw new Error("invalid hook settings file");
    const bytes = readRegularFileBytesIfPresent(path, LIMIT_BYTES, stat);
    if (!bytes) throw new Error("hook settings file disappeared");
    return observeSettings(bytes, root);
  } catch {
    return { hooks: [], issues: [SETTINGS] };
  }
}
