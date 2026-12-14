import { execFileSync } from "node:child_process";
import { realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { validatedFindingFile } from "./reported-source-evidence.js";

type GitConfigValue = { value: string; originFile?: string };
type ConfigSelection =
  { status: "found"; entry: GitConfigValue } | { status: "absent" | "unavailable" };

const REPOSITORY_ENV = new Set([
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_COMMON_DIR",
  "GIT_OBJECT_DIRECTORY",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_PREFIX",
  "GIT_CONFIG",
]);

export function governedGitEnv(input = process.env): NodeJS.ProcessEnv {
  const env = Object.fromEntries(
    Object.entries(input).filter(([name]) => !REPOSITORY_ENV.has(name.toUpperCase())),
  );
  return { ...env, GIT_OPTIONAL_LOCKS: "0", GIT_TERMINAL_PROMPT: "0" };
}

function readGit(cwd: string, args: string[], env: NodeJS.ProcessEnv): string {
  return execFileSync("git", ["-C", cwd, ...args], {
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 5_000,
    env,
  });
}

/** Resolve the checked worktree without inheriting selectors for a different repository. */
export function readGovernedWorktreeRoot(cwd: string): string | undefined {
  try {
    const root = readGit(cwd, ["rev-parse", "--show-toplevel"], governedGitEnv()).replace(
      /\r?\n$/,
      "",
    );
    return isAbsolute(root) ? root : undefined;
  } catch {
    return undefined;
  }
}

export function gitConfigValueArgs(key: string, asPath = false): string[] {
  return [
    "config",
    "--null",
    "--show-origin",
    "--includes",
    ...(asPath ? ["--type=path"] : []),
    "--get",
    key,
  ];
}

/** Parse the selected value and origin from one Git output record. */
export function parseGitConfigValue(stdout: string): GitConfigValue | undefined {
  const fields = stdout.split("\0");
  const [origin, value, end] = fields;
  if (fields.length !== 3 || !origin || end !== "") return undefined;
  return origin.startsWith("file:") && origin.length > 5
    ? { value, originFile: origin.slice(5) }
    : { value };
}

function selectGitConfig(
  cwd: string,
  key: string,
  env: NodeJS.ProcessEnv,
  asPath: boolean,
): ConfigSelection {
  try {
    const entry = parseGitConfigValue(readGit(cwd, gitConfigValueArgs(key, asPath), env));
    return entry ? { status: "found", entry } : { status: "unavailable" };
  } catch (error) {
    const status = (error as { status?: number }).status;
    return { status: status === 1 ? "absent" : "unavailable" };
  }
}

export function readGitConfigValue(cwd: string, key: string): GitConfigValue | undefined {
  const selected = selectGitConfig(cwd, key, governedGitEnv(), false);
  return selected.status === "found" ? selected.entry : undefined;
}

/** Keep an origin label only when the canonical file belongs to this project. */
export function gitConfigOriginLabel(
  cwd: string,
  originFile?: string,
  env = governedGitEnv(),
): string | undefined {
  if (originFile === undefined) return undefined;
  try {
    const root = realpathSync.native(cwd);
    const filePath = isAbsolute(originFile)
      ? originFile
      : resolve(
          readGit(cwd, ["rev-parse", "--show-toplevel"], env).replace(/\r?\n$/, ""),
          originFile,
        );
    const file = realpathSync.native(filePath);
    if (!statSync(file).isFile()) return undefined;
    const rel = relative(root, file);
    if (isAbsolute(rel)) return undefined;
    const segments = rel.split(sep);
    if (segments[0] === "..") return undefined;
    return validatedFindingFile(segments.join("/"));
  } catch {
    return undefined;
  }
}

/** Read the effective hook directory and the config file that selected it. */
export function describeHooksDirectory(cwd: string): {
  dir: string;
  hooksPath?: string;
  originFile?: string;
  unavailable?: true;
} {
  const fallback = resolve(cwd, ".git", "hooks");
  const env = governedGitEnv();
  const selection = selectGitConfig(cwd, "core.hooksPath", env, true);
  if (selection.status === "unavailable") return { dir: fallback, unavailable: true };
  if (selection.status === "found") {
    const { value: hooksPath, originFile } = selection.entry;
    if (!hooksPath) return { dir: fallback, unavailable: true };
    try {
      const top = readGit(cwd, ["rev-parse", "--show-toplevel"], env).replace(/\r?\n$/, "");
      return { dir: resolve(top, hooksPath), hooksPath, originFile };
    } catch {
      return { dir: fallback, unavailable: true };
    }
  }
  try {
    const local = readGit(cwd, ["rev-parse", "--git-path", "hooks"], env).replace(/\r?\n$/, "");
    return { dir: local ? resolve(cwd, local) : fallback };
  } catch {
    return { dir: fallback };
  }
}
