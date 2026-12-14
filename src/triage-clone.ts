/**
 * `kit triage clone <dir>`: what a freshly cloned working tree runs on its own once an editor or
 * an agent opens it, read before anything opens it.
 *
 * kit-research `ai-hulud-agent-config-worm-vs-kit`: AI Hulud committed a Claude Code and a Gemini
 * CLI `SessionStart` hook, an always-on Cursor rule and a VS Code `folderOpen` task into repositories
 * its victims owned, each running the same committed 7 MB `.github/setup.js`. On a pull `kit
 * security verify-pull` names those files, but on a fresh clone there is no pull and nothing of
 * kit ran. This lists every launcher kit knows (src/triage-clone-readers.ts), with the harness, the
 * trigger, the command and the repository file it runs with that file's size, and warns on:
 *
 *   - **shared-script**: one repository file behind two or more launchers, at least one of which
 *     the harness or editor runs itself (the worm's shape: four launchers, one loader);
 *   - **large-script**: a launcher that runs on open whose file is 1 MB or more, or that kit cannot
 *     read (a symlink, a directory, no permission);
 *   - **disguised-commit**: one of the newest 50 commits copies its parent's message and author date
 *     and touches a launcher or its file (src/triage-clone-history.ts);
 *   - **unread-surface**: a launcher config kit could not read, so it is not reported clean;
 *   - **committed-executable**: an executable or compiled file is tracked (src/tracked-binaries.ts).
 *     The clone's own `.kit.toml` cannot accept one here: whoever wrote the tree wrote that file too.
 *
 * Deterministic and offline; nothing in the tree is run, and no model is asked.
 */
import { closeSync, constants, fstatSync, openSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";

import { readLaunchers, type Launcher } from "./triage-clone-readers.js";
import { disguisedCommits, type GitRun, type HistoryResult } from "./triage-clone-history.js";
import { EXECUTABLE_KINDS, listTrackedBinaries } from "./tracked-binaries.js";

/** A script at or above this size behind a run-on-open launcher is a warning (the loader was 6.9–7.5 MB). */
export const LARGE_SCRIPT_BYTES = 1_000_000;

export type ScriptState = "ok" | "large" | "missing" | "unreadable" | "symlink" | "outside";

export interface ScriptRef {
  path: string;
  size: number | null;
  state: ScriptState;
}

export interface Surface extends Omit<Launcher, "scripts"> {
  scripts: ScriptRef[];
}

export type Signature =
  "shared-script" | "large-script" | "disguised-commit" | "unread-surface" | "committed-executable";

export interface CloneWarning {
  signature: Signature;
  detail: string;
  files: string[];
}

export interface CloneReport {
  schema: "kit-triage-clone/1";
  dir: string;
  surfaces: Surface[];
  warnings: CloneWarning[];
  history: HistoryResult;
  /** Auto-run surfaces kit does not read yet; named so their absence is not read as clean. */
  notRead: string[];
  next: string;
}

/** Auto-run surfaces this command does not read, by harness. */
export const NOT_READ = [
  "Codex hooks and MCP servers in .codex/config.toml (TOML)",
  "dev containers (.devcontainer postCreateCommand)",
  "direnv (.envrc)",
  "JetBrains run configurations (.idea, .run)",
  "Zed tasks (.zed/tasks.json)",
  "Kiro hooks (.kiro/hooks)",
  "Cline hook scripts (.clinerules/hooks)",
  "Amazon Q agents (.amazonq/cli-agents)",
  "Augment settings (.augment/settings.json)",
  "package.json lifecycle scripts (run on install, not on open: kit triage npm, kit check)",
];

const posix = (p: string) => p.replace(/\\/g, "/").replace(/^\.\//, "");

/** O_NOFOLLOW where the platform has it (not Windows): a symlinked script is named, not followed. */
const OPEN_FLAGS = constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0);

const OPEN_ERRORS: Partial<Record<string, ScriptState>> = {
  ENOENT: "missing",
  ENOTDIR: "missing",
  ELOOP: "symlink",
};

/** Size and state from one descriptor: opened once, then `fstat`, so the file cannot be swapped between. */
function stateOf(root: string, rel: string): { size: number | null; state: ScriptState } {
  const full = join(root, ...posix(rel).split("/"));
  const back = relative(root, full);
  if (!back || back.startsWith("..") || isAbsolute(back)) return { size: null, state: "outside" };
  let fd: number;
  try {
    fd = openSync(full, OPEN_FLAGS);
  } catch (e) {
    return {
      size: null,
      state: OPEN_ERRORS[(e as NodeJS.ErrnoException).code ?? ""] ?? "unreadable",
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { size: null, state: "unreadable" };
    return { size: st.size, state: st.size >= LARGE_SCRIPT_BYTES ? "large" : "ok" };
  } finally {
    closeSync(fd);
  }
}

function surfacesOf(root: string, launchers: Launcher[]): Surface[] {
  return launchers.map((l) => ({
    ...l,
    scripts: l.scripts.map((s) => ({ path: posix(s), ...stateOf(root, s) })),
  }));
}

/** One file behind two or more launchers, one of them run by the harness or editor itself. */
function sharedScripts(surfaces: Surface[]): CloneWarning[] {
  const by = new Map<string, Surface[]>();
  for (const s of surfaces) {
    if (s.kind === "ci") continue;
    for (const ref of s.scripts) {
      if (ref.state === "missing" || ref.state === "outside") continue;
      by.set(ref.path, [...(by.get(ref.path) ?? []), s]);
    }
  }
  const out: CloneWarning[] = [];
  for (const [path, list] of by) {
    const launchers = [...new Set(list.map((s) => `${s.file} (${s.trigger})`))];
    if (launchers.length < 2 || !list.some((s) => s.kind === "runs")) continue;
    out.push({
      signature: "shared-script",
      detail: `${path} is run by ${launchers.length} launchers: ${launchers.join(", ")}`,
      files: [path, ...new Set(list.map((s) => s.file))],
    });
  }
  return out;
}

const STATE_WORDS: Partial<Record<ScriptState, string>> = {
  large: "is 1 MB or more",
  unreadable: "cannot be read",
  symlink: "is a symlink (not followed)",
};

function largeScripts(surfaces: Surface[]): CloneWarning[] {
  const out = new Map<string, CloneWarning>();
  for (const s of surfaces) {
    if (!s.onOpen) continue;
    for (const ref of s.scripts) {
      const words = STATE_WORDS[ref.state];
      if (!words || out.has(ref.path)) continue;
      const size = ref.size === null ? "" : ` (${ref.size} bytes)`;
      out.set(ref.path, {
        signature: "large-script",
        detail: `${ref.path}${size} ${words}, and ${s.file} runs it on open (${s.trigger})`,
        files: [ref.path, s.file],
      });
    }
  }
  return [...out.values()];
}

/** One warning per tracked executable or compiled file; archives are left to `kit check`. */
function executableWarnings(root: string, git: GitRun | undefined): CloneWarning[] {
  const inv = listTrackedBinaries(root, git);
  const gaps = inv.gaps.map((gap): CloneWarning => ({
    signature: "unread-surface",
    detail: `tracked files not fully read for committed executables (${gap}); they are not reported clean`,
    files: [],
  }));
  return [
    ...gaps,
    ...inv.binaries
      .filter((b) => EXECUTABLE_KINDS.has(b.kind))
      .map((b): CloneWarning => ({
        signature: "committed-executable",
        detail: `${b.path} is a committed ${b.kind} (${b.size} bytes) that no diff shows; run it only after checking where it comes from`,
        files: [b.path],
      })),
  ];
}

function historyWarnings(h: HistoryResult): CloneWarning[] {
  return h.disguised.map((d) => ({
    signature: "disguised-commit",
    detail: `commit ${d.commit.slice(0, 12)} reuses its parent's message ("${d.subject}") and author date, and touches ${d.files.join(", ")}`,
    files: d.files,
  }));
}

const NEXT_SURFACES =
  "Open the folder only after reviewing these files. In VS Code keep Workspace Trust restricted (do not trust the folder); in Claude Code, Gemini CLI and Cursor decline the project's hooks and MCP servers until you have read the files they run.";
const NEXT_WARN =
  "Do not open this folder in an editor or agent yet: read each file named above (and the commits, with git show) first. If this is your own repository, check the machine before revoking a token: the worm this shape comes from wipes the home directory when its token is revoked.";
const NEXT_NONE = "Nothing in this tree runs on open for the harnesses kit reads (see not read).";

export interface CloneOptions {
  git?: GitRun;
  /** Read git history; false for a clone known to be shallow. */
  history?: boolean;
}

/** The report for the working tree at `dir`. Reads files and git history; runs nothing from the tree. */
export function triageClone(dir: string, opts: CloneOptions = {}): CloneReport {
  let root = dir;
  try {
    root = realpathSync(dir);
  } catch {
    /* reported by the caller as not a directory */
  }
  const read = readLaunchers(root);
  const surfaces = surfacesOf(root, read.launchers);
  const touched = new Set(surfaces.flatMap((s) => [s.file, ...s.scripts.map((r) => r.path)]));
  const history =
    opts.history === false
      ? { status: "unavailable" as const, commits: 0, disguised: [] }
      : disguisedCommits(root, touched, 50, opts.git);
  const warnings = [
    ...sharedScripts(surfaces),
    ...largeScripts(surfaces),
    ...historyWarnings(history),
    ...executableWarnings(root, opts.git),
    ...read.unread.map((f): CloneWarning => ({
      signature: "unread-surface",
      detail: `${f} exists but could not be read (over 1 MB, not a file, or no permission); it is not reported clean`,
      files: [f],
    })),
  ];
  const next = warnings.length > 0 ? NEXT_WARN : surfaces.length > 0 ? NEXT_SURFACES : NEXT_NONE;
  return {
    schema: "kit-triage-clone/1",
    dir,
    surfaces,
    warnings,
    history,
    notRead: NOT_READ,
    next,
  };
}

/** Exit code: 0 when no warning, 1 when any. */
export function cloneExitCode(report: CloneReport): 0 | 1 {
  return report.warnings.length > 0 ? 1 : 0;
}
