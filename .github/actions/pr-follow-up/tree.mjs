// The git half of a Codex repair, run by kit's script outside the sandbox. Codex edits files in
// `work`; everything after that is read from git objects, which no sandboxed process can write.
//
// git runs without the branch's hooks and without the person's filters: `core.hooksPath` is empty
// and, except for fetch and push, no global or system config is read. The repository's own config is
// in `work/.git`, which the sandbox keeps read-only.
import { execFileSync } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import { join, posix } from "node:path";

/** Why a repair stopped, in words that may stand in a public comment. Other errors may not. */
export class Stopped extends Error {}

const SAFE = [
  "core.hooksPath=/dev/null",
  "core.fsmonitor=false",
  "core.symlinks=true",
  "core.protectHFS=true",
  "core.protectNTFS=true",
  "core.attributesFile=/dev/null",
  "submodule.recurse=false",
  "push.followTags=false",
  "push.recurseSubmodules=no",
  "advice.detachedHead=false",
].flatMap((setting) => ["-c", setting]);
const LOCAL = { GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };

/** git for one repository folder; `remote` keeps the person's credentials config. */
export function gitIn(dir, { env = {}, remote = false } = {}) {
  return (...args) =>
    execFileSync("git", ["-C", dir, ...SAFE, ...args], {
      encoding: "utf8",
      env: { ...process.env, ...(remote ? {} : LOCAL), GIT_TERMINAL_PROMPT: "0", ...env },
      maxBuffer: 64 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 300_000,
    }).replace(/\n$/, "");
}

/** The files in `dir` as a tree object, whatever its own index says. */
export function snapshot(repo, dir) {
  const index = join(repo, ".git", "kit-snapshot-index");
  rmSync(index, { force: true });
  const git = gitIn(dir, {
    env: { GIT_DIR: join(repo, ".git"), GIT_WORK_TREE: dir, GIT_INDEX_FILE: index },
  });
  try {
    git("add", "--all", "--", ".");
    return git("write-tree");
  } finally {
    rmSync(index, { force: true });
  }
}

/** Every path that differs between two trees, with its mode and blob on the new side. */
export function changes(repo, from, to) {
  const out = gitIn(repo)(
    "diff-tree",
    "-r",
    "-z",
    "--raw",
    "--no-renames",
    "--no-abbrev",
    from,
    to,
  );
  const parts = out.split("\0").filter(Boolean);
  const list = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const [oldMode, mode, , blob] = parts[i].slice(1).split(" ");
    list.push({ path: parts[i + 1], oldMode, mode, blob });
  }
  return list;
}

/** Whether a link at `path` can lead out of the tree, or into its `.git`. */
export function linkLeaves(path, target) {
  if (posix.isAbsolute(target) || /^[A-Za-z]:|\\/.test(target)) return true;
  const parts = target.split("/").filter((part) => part !== "" && part !== ".");
  const names = parts.slice(parts.findIndex((part) => part !== ".."));
  // `..` after a name can climb out through another link, so only leading ones are understood.
  if (parts.some((part) => part !== "..") && names.includes("..")) return true;
  const to = posix.join(posix.dirname(path), ...parts);
  return to === ".." || to.startsWith("../") || /^\.git(?:\/|$)/i.test(to);
}

/** Links that leave the tree and submodules, anywhere in `tree`. */
export function strayEntries(repo, tree) {
  const git = gitIn(repo);
  return git("ls-tree", "-r", "-z", tree)
    .split("\0")
    .filter(Boolean)
    .flatMap((line) => {
      const [meta, path] = line.split(/\t(.*)/s);
      const [mode, , blob] = meta.split(" ");
      if (mode === "160000") return [`${path} (submodule)`];
      if (mode !== "120000") return [];
      return linkLeaves(path, git("cat-file", "blob", blob))
        ? [`${path} (link out of the tree)`]
        : [];
    });
}

/** Changed files that still hold a conflict marker. */
export function markers(repo, list) {
  const git = gitIn(repo);
  return list
    .filter((c) => c.mode.startsWith("100"))
    .filter((c) => /^(?:<{7} |>{7} )/m.test(git("cat-file", "blob", c.blob)))
    .map((c) => c.path);
}

/** Put `commit` in `work`, with nothing left of an earlier repair but the gate files and modules. */
export function checkout(work, commit, keep) {
  const git = gitIn(work);
  for (const state of ["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "index.lock"])
    rmSync(join(work, ".git", state), { force: true });
  git("checkout", "--quiet", "--force", "--detach", commit);
  git("clean", "--quiet", "-ffdx", ...keep.flatMap((path) => ["-e", path]));
}

/** Start merging `base` into the checked-out head. Conflicts stay in the files; returns their paths. */
export function startMerge(work, base) {
  try {
    gitIn(work, { env: IDENTITY })("merge", "--no-commit", "--no-ff", "--quiet", base);
  } catch (error) {
    // A failure with unmerged paths is the conflict the agent is here for. Anything else is a fault.
    if (!gitIn(work)("ls-files", "--unmerged")) throw error;
  }
  const unmerged = gitIn(work)("diff", "--name-only", "--diff-filter=U", "-z");
  return unmerged.split("\0").filter(Boolean);
}

const IDENTITY = {
  GIT_AUTHOR_NAME: "kit",
  GIT_AUTHOR_EMAIL: "kit@localhost",
  GIT_COMMITTER_NAME: "kit",
  GIT_COMMITTER_EMAIL: "kit@localhost",
};

/** The person's own name and address, as their commits have; the push uses their login too. */
function identity(work) {
  const git = gitIn(work, { remote: true });
  const [name, email] = ["user.name", "user.email"].map((key) => git("config", "--get", key));
  return {
    GIT_AUTHOR_NAME: name,
    GIT_AUTHOR_EMAIL: email,
    GIT_COMMITTER_NAME: name,
    GIT_COMMITTER_EMAIL: email,
  };
}

export function commit(work, tree, parents, message) {
  const git = gitIn(work, { env: identity(work) });
  return git("commit-tree", tree, ...parents.flatMap((p) => ["-p", p]), "-m", message);
}

/** A second folder that holds `tree` with `head` as HEAD, so the change is what git calls staged. */
export function checkFolder(work, dir, head, tree) {
  dropFolder(work, dir);
  gitIn(work)("worktree", "add", "--quiet", "--detach", "--no-checkout", dir, head);
  const git = gitIn(dir);
  git("read-tree", tree);
  git("checkout-index", "--all", "--force");
}

export function dropFolder(work, dir) {
  if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  gitIn(work)("worktree", "prune");
}

/** Push one commit to one branch, when that branch is still at `head`. A plain push, never forced. */
export function push(work, sha, branch, head) {
  const git = gitIn(work, { remote: true });
  const ref = `refs/heads/${branch}`;
  git("check-ref-format", ref);
  const now = git("ls-remote", "--exit-code", "origin", ref).split("\t")[0];
  if (now !== head)
    throw new Stopped("the branch moved while the repair ran, so nothing was pushed");
  git("merge-base", "--is-ancestor", head, sha);
  git("push", "--quiet", "--no-follow-tags", "origin", `${sha}:${ref}`);
}
