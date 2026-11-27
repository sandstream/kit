import { execFileSync } from "node:child_process";
import { existsSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { validatedFindingFile } from "./reported-source-evidence.js";

type GitConfigValue = { value: string; originFile?: string };

function readGit(cwd: string, args: string[], env?: NodeJS.ProcessEnv): string {
  return execFileSync("git", ["-C", cwd, ...args], {
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "ignore"],
    env,
  });
}

export function gitConfigValueArgs(key: string): string[] {
  return ["config", "--null", "--show-origin", "--get", key];
}

/** Parse the selected value and its origin from the same Git output record. */
export function parseGitConfigValue(stdout: string): GitConfigValue | undefined {
  const fields = stdout.split("\0");
  const [origin, value, end] = fields;
  if (fields.length !== 3 || !origin || end !== "") return undefined;
  return origin.startsWith("file:") && origin.length > 5
    ? { value, originFile: origin.slice(5) }
    : { value };
}

export function readGitConfigValue(cwd: string, key: string): GitConfigValue | undefined {
  try {
    return parseGitConfigValue(readGit(cwd, gitConfigValueArgs(key)));
  } catch {
    return undefined;
  }
}

/** Keep a file named by Git only when its real path is inside this checkout. */
export function gitConfigOriginLabel(
  cwd: string,
  originFile?: string,
  env?: NodeJS.ProcessEnv,
): string | undefined {
  if (originFile === undefined) return undefined;
  try {
    const root = realpathSync.native(cwd);
    // Git prints relative origins from the top level even for a command run in a subdirectory.
    const filePath = isAbsolute(originFile)
      ? originFile
      : resolve(
          readGit(cwd, ["rev-parse", "--show-toplevel"], env).replace(/\r?\n$/, ""),
          originFile,
        );
    const file = realpathSync.native(filePath);
    const rel = relative(root, file);
    if (isAbsolute(rel)) return undefined;
    const segments = rel.split(sep);
    if (segments[0] === "..") return undefined;
    return validatedFindingFile(segments.join("/"));
  } catch {
    return undefined;
  }
}

/** Resolve the hook directory and retain the effective Git setting that selected it. */
export function describeHooksDirectory(
  gitDir: string,
  cwd: string,
): {
  dir: string;
  hooksPath?: string;
  originFile?: string;
} {
  const repoRoot = isAbsolute(gitDir) ? dirname(gitDir) : cwd;
  const selected = readGitConfigValue(repoRoot, "core.hooksPath");
  const hooksPath = selected?.value.trim();
  if (hooksPath) {
    return {
      dir: isAbsolute(hooksPath) ? hooksPath : resolve(repoRoot, hooksPath),
      hooksPath,
      originFile: selected?.originFile,
    };
  }
  const local = resolve(cwd, gitDir);
  // In a linked worktree (`git worktree add`) `.git` is a FILE pointing at the shared repository,
  // and git runs the hooks of the common directory. `<cwd>/.git/hooks` does not exist there, so
  // every hook read as "not installed" and an install could not land. Ask git where it looks.
  if (!isAbsolute(gitDir) && existsSync(local) && !statSync(local).isDirectory()) {
    try {
      const p = readGit(repoRoot, ["rev-parse", "--git-path", "hooks"]).trim();
      if (p) return { dir: isAbsolute(p) ? p : resolve(repoRoot, p) };
    } catch {
      /* git absent or not a repository: keep the conventional path */
    }
  }
  return { dir: resolve(local, "hooks") };
}
