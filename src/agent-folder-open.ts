/**
 * Rows for the VS Code tasks a project runs when its folder is opened.
 *
 * A `.vscode/tasks.json` task with `"runOptions": { "runOn": "folderOpen" }` is started by the
 * editor, not by an agent, so no tool-call gate sees it. The AI Hulud worm planted one running
 * `node .github/setup.js`, next to `SessionStart` hooks running the same file. `kit agent-audit`
 * warned on the hooks and gave the task no row at all, and neither did `kit check` (kit-research
 * `ai-hulud-agent-config-worm-vs-kit`, the `runs-on-open` item of `agent-config-audit-vs-kit`).
 *
 * Each such task gets a warning naming its label, its command and the repository file it runs,
 * resolved the way hook scripts are (`scriptPaths`, src/agent-hook-scripts.ts). The command and the
 * file get the hooks' malware-shape check (`auditHookBody`); a match fails. A file over kit's read
 * limit is still named, as not read. VS Code asks before it runs an automatic task unless
 * `task.allowAutomaticTasks` is on, and runs none in an untrusted workspace: the row says so and
 * does not claim the task runs unasked.
 */
import { statSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { auditHookBody } from "./agent-audit.js";
import { scriptPaths } from "./agent-hook-scripts.js";
import { readInstructionFile } from "./instruction-scan-files.js";
import type { SecurityCheckResult } from "./security-types.js";
import { folderOpenTasks, workspaceRelative, type FolderOpenTask } from "./vscode-tasks.js";

const TASKS = ".vscode/tasks.json";
const WHEN =
  "when the folder is opened in VS Code or a fork (Cursor, Windsurf), once the workspace is trusted; VS Code asks first unless task.allowAutomaticTasks is on";

/** The repository files a task command runs, inside `root`. */
export function folderOpenScripts(command: string, root: string): string[] {
  return scriptPaths(workspaceRelative(command), root).filter((rel) => {
    const back = relative(root, resolve(root, rel));
    return back !== "" && !back.startsWith("..") && !isAbsolute(back);
  });
}

/** What reading the file found: malware reasons, or a note on why its content is unchecked. */
function scriptVerdict(full: string): { why: string[]; note: string } | null {
  const body = readInstructionFile(full);
  if (body !== null) {
    const note =
      "no known malware shape in it, but any install script or agent edit can rewrite it";
    return { why: auditHookBody(body), note };
  }
  let size: number;
  try {
    const st = statSync(full);
    if (!st.isFile()) return null;
    size = st.size;
  } catch {
    return null;
  }
  const note =
    size > 1_000_000
      ? `not read: ${(size / 1_000_000).toFixed(1)} MB, over kit's 1 MB read limit, so its content is unchecked; a large script run on folder open is itself worth a look`
      : "not read, so its content is unchecked";
  return { why: [], note };
}

function failRow(task: FolderOpenTask, what: string, why: string[]): SecurityCheckResult {
  return {
    category: "exposure",
    name: `malware-shaped folderOpen task "${task.label}" (${TASKS})`,
    status: "fail",
    severity: "high",
    detail: `${what}, run by task "${task.label}" in ${TASKS} ${WHEN}, ${why.join("; ")}`,
    suggestion: `remove the task from ${TASKS} and inspect what it runs; do not open the folder in an editor with automatic tasks allowed`,
  };
}

function warnRow(task: FolderOpenTask, command: string, detail: string): SecurityCheckResult {
  return {
    category: "exposure",
    name: `folderOpen task "${task.label}" runs \`${command}\` (${TASKS})`,
    status: "warn",
    severity: "low",
    detail,
    suggestion: `confirm the task is yours and reviewed, or remove "runOn": "folderOpen" from ${TASKS}`,
  };
}

/** The rows for one command line of one task. */
function commandRows(task: FolderOpenTask, command: string, root: string): SecurityCheckResult[] {
  const shapes = auditHookBody(command);
  if (shapes.length > 0) return [failRow(task, `\`${command}\``, shapes)];
  const scripts = folderOpenScripts(command, root);
  const rows: SecurityCheckResult[] = [];
  for (const rel of scripts) {
    const verdict = scriptVerdict(resolve(root, rel));
    if (!verdict) continue;
    if (verdict.why.length > 0) {
      rows.push(failRow(task, rel, verdict.why));
      continue;
    }
    rows.push(warnRow(task, command, `${TASKS} runs ${rel} ${WHEN}; ${verdict.note}`));
  }
  if (rows.length > 0) return rows;
  return [
    warnRow(
      task,
      command,
      `${TASKS} runs \`${command}\` ${WHEN}; no repository file named in it and no known malware shape`,
    ),
  ];
}

/** Rows for the folder-open tasks in a `tasks.json` text, with scripts resolved under `root`. */
export function folderOpenTaskRows(text: string, root: string): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const task of folderOpenTasks(text))
    for (const command of task.commands) rows.push(...commandRows(task, command, root));
  return rows;
}

/** Rows for `<root>/.vscode/tasks.json`; none when it is absent or unreadable. */
export function runFolderOpenAudit(root: string): SecurityCheckResult[] {
  const text = readInstructionFile(join(root, ".vscode", "tasks.json"));
  return text === null ? [] : folderOpenTaskRows(text, root);
}
