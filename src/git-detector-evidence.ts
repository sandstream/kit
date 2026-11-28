import { accessSync, constants, lstatSync, realpathSync, type BigIntStats } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, sep } from "node:path";
import { matchesGeneratedGitDetectorHook } from "./hooks.js";
import { sameFileObservation } from "./regular-file-digest.js";
import { validatedGitFindingFile } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const HOOKS = ["pre-commit", "post-commit"] as const;
type Hook = (typeof HOOKS)[number];
type HookStatus = "configured" | "missing" | "unverified";
type HookSource = { hook: Hook; file?: string };
type HookObservation = { path: string; status: HookStatus; source: HookSource; stat?: BigIntStats };

export type GitDetectorObservation =
  { status: HookStatus; sources?: HookSource[] } | { status: "not-applicable"; sources?: never };

type Selection = { root: string; paths: [string, string] };
const READ_LIMIT = 64 * 1024;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function localAbsolutePath(path: string): boolean {
  if (!isAbsolute(path) || /[\u0000-\u001f\u007f\uFFFD]/u.test(path)) return false;
  return process.platform !== "win32" || /^[A-Za-z]:[\\/]/.test(path);
}

/** Ask Git for the actual directory selection, including worktree and core.hooksPath handling. */
async function selectHooks(root: string): Promise<Selection | GitDetectorObservation> {
  const result = await execFileNoThrow(
    "git",
    [
      "rev-parse",
      "--path-format=absolute",
      "--show-toplevel",
      "--git-path",
      "hooks/pre-commit",
      "--git-path",
      "hooks/post-commit",
    ],
    {
      cwd: root,
      timeout: 5_000,
      maxBuffer: READ_LIMIT,
      env: {
        ...process.env,
        LC_ALL: "C",
        GIT_ALLOW_PROTOCOL: "",
        GIT_NO_LAZY_FETCH: "1",
        GIT_TERMINAL_PROMPT: "0",
      },
    },
  );
  if (!result.ok) {
    const outside =
      result.exitCode === 128 &&
      /^fatal: (?:not a git repository|this operation must be run in a work tree)\b/m.test(
        result.stderr,
      );
    return { status: outside ? "not-applicable" : "unverified" };
  }
  const paths = result.stdout.replace(/\r?\n$/, "").split(/\r?\n/);
  const [top, pre, post] = paths;
  if (
    paths.length !== 3 ||
    !paths.every(localAbsolutePath) ||
    basename(pre) !== HOOKS[0] ||
    basename(post) !== HOOKS[1] ||
    relative(dirname(pre), dirname(post)) !== ""
  ) {
    return { status: "unverified" };
  }
  const canonical = realpathSync.native(top);
  if (relative(realpathSync.native(root), canonical) !== "") return { status: "unverified" };
  return { root: canonical, paths: [pre, post] };
}

function hookSource(root: string, path: string, hook: Hook): HookSource {
  try {
    const parent = realpathSync.native(dirname(path));
    const file = validatedGitFindingFile(relative(root, join(parent, hook)).split(sep).join("/"));
    return file === undefined ? { hook } : { hook, file };
  } catch {
    return { hook };
  }
}

function inspectHook(root: string, path: string, hook: Hook): HookObservation {
  const source = hookSource(root, path, hook);
  const base = { path, source };
  try {
    const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (!stat) return { ...base, status: "missing" };
    if (!stat.isFile()) return { ...base, stat, status: "unverified" };
    if (process.platform !== "win32") {
      if ((stat.mode & 0o111n) === 0n) return { ...base, stat, status: "missing" };
      accessSync(path, constants.X_OK);
    }
    const bytes = readRegularFileBytesIfPresent(path, READ_LIMIT, stat);
    const recognized = bytes && matchesGeneratedGitDetectorHook(hook, decoder.decode(bytes));
    return { ...base, stat, status: recognized ? "configured" : "unverified" };
  } catch {
    return { ...base, status: "unverified" };
  }
}

function stableHook({ path, stat }: HookObservation): boolean {
  const current = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  return stat ? current !== undefined && sameFileObservation(stat, current) : current === undefined;
}

/** Describe the current target hooks. No hook is executed and no earlier coverage is inferred. */
export async function observeTargetGitDetector(root: string): Promise<GitDetectorObservation> {
  try {
    const selected = await selectHooks(root);
    if ("status" in selected) return selected;
    const observed = HOOKS.map((hook, index) =>
      inspectHook(selected.root, selected.paths[index], hook),
    );
    const after = await selectHooks(root);
    if (
      "status" in after ||
      after.root !== selected.root ||
      after.paths.some((path, index) => path !== selected.paths[index])
    ) {
      return { status: "unverified" };
    }
    const issues = observed.filter(({ status }) => status !== "configured");
    const sources = (issues.length ? issues : observed).map(({ source }) => source);
    if (observed.some((hook) => !stableHook(hook) || hook.status === "unverified"))
      return { status: "unverified", sources };
    return { status: issues.length ? "missing" : "configured", sources };
  } catch {
    return { status: "unverified" };
  }
}
