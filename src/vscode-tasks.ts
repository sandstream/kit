/**
 * The VS Code tasks that run when the folder is opened, read from a `.vscode/tasks.json` text.
 *
 * A task with `"runOptions": { "runOn": "folderOpen" }` is started by the editor itself when the
 * folder opens (VS Code asks first unless `task.allowAutomaticTasks` is on, and only in a trusted
 * workspace; Cursor and Windsurf read the same file). The AI Hulud worm planted one running
 * `node .github/setup.js` next to its agent hooks (kit-research `ai-hulud-agent-config-worm-vs-kit`).
 *
 * `tasks.json` is JSONC: comments and trailing commas are allowed, and VS Code's own template
 * starts with a `//` comment, so a plain `JSON.parse` would see no task at all. Pure.
 */

/** One task that runs on folder open: its label and each command line it can run. */
export interface FolderOpenTask {
  label: string;
  /** The command with its arguments, once per platform variant (`windows`, `linux`, `osx`). */
  commands: string[];
}

/** The index just past a string literal starting at `start` (a `"`). */
function stringEnd(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
  return i + 1;
}

/** The index just past a comment starting at `start`, or `start` when none starts there. */
function commentEnd(text: string, start: number): number {
  if (text.startsWith("//", start)) {
    const nl = text.indexOf("\n", start);
    return nl === -1 ? text.length : nl;
  }
  if (text.startsWith("/*", start)) {
    const close = text.indexOf("*/", start + 2);
    return close === -1 ? text.length : close + 2;
  }
  return start;
}

/** `text` with JSONC comments removed and trailing commas dropped; strings are left as they are. */
export function stripJsonc(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    if (text[i] === '"') {
      const end = stringEnd(text, i);
      out += text.slice(i, end);
      i = end;
      continue;
    }
    const end = commentEnd(text, i);
    if (end > i) {
      i = end;
      continue;
    }
    out += text[i];
    i++;
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

/** A string, or the `value` of VS Code's `{ value, quoting }` form. */
function word(raw: unknown): string | null {
  if (typeof raw === "string") return raw;
  const value = (raw as { value?: unknown } | null)?.value;
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.filter((v) => typeof v === "string").join(" ");
  return null;
}

/** `command` plus `args` of one task or platform block, or null when it has no command. */
function commandLine(block: unknown, inherited: string | null): string | null {
  if (!block || typeof block !== "object") return null;
  const b = block as { command?: unknown; args?: unknown };
  const command = word(b.command) ?? inherited;
  if (!command) return null;
  const args = Array.isArray(b.args) ? b.args.map(word).filter((a): a is string => !!a) : [];
  return [command, ...args].join(" ");
}

const PLATFORMS = ["windows", "linux", "osx"] as const;

function isFolderOpen(task: Record<string, unknown>): boolean {
  const run = task.runOptions as { runOn?: unknown } | undefined;
  return run?.runOn === "folderOpen";
}

/** The command lines of one task: its own, then each platform block's, without repeats. */
function taskCommands(task: Record<string, unknown>): string[] {
  const own = commandLine(task, null);
  const lines = [own];
  for (const p of PLATFORMS) lines.push(commandLine(task[p], word(task.command)));
  return [...new Set(lines.filter((l): l is string => !!l))];
}

/** The tasks in a `tasks.json` text that run on folder open. A text that does not parse has none. */
export function folderOpenTasks(text: string): FolderOpenTask[] {
  let obj: unknown;
  try {
    obj = JSON.parse(stripJsonc(text));
  } catch {
    return [];
  }
  const tasks = (obj as { tasks?: unknown } | null)?.tasks;
  if (!Array.isArray(tasks)) return [];
  const out: FolderOpenTask[] = [];
  for (const raw of tasks) {
    if (!raw || typeof raw !== "object" || !isFolderOpen(raw as Record<string, unknown>)) continue;
    const task = raw as Record<string, unknown>;
    const label = typeof task.label === "string" ? task.label : "(no label)";
    out.push({ label, commands: taskCommands(task) });
  }
  return out;
}

/** `${workspaceFolder}/` and `${workspaceRoot}/` removed, so the path reads as repository-relative. */
export function workspaceRelative(command: string): string {
  return command.replace(/\$\{workspace(?:Folder|Root)\}[\\/]/g, "");
}
