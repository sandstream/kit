import { createHash } from "node:crypto";
import { accessSync, constants, lstatSync, realpathSync } from "node:fs";
import { basename, delimiter, dirname, isAbsolute, join } from "node:path";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow, type ExecResult } from "./utils/execFileNoThrow.js";

const PROFILE = "kit-gitleaks-default-all-local-history-v1";
const MAX_TIPS = 128;
const MAX_COMMITS = 25_000;
const MAX_BINARY_BYTES = 64 * 1024 * 1024;
const GIT_LOG_OPTIONS = "--full-history --diff-filter=tuxdb";
const COMMIT = /^[a-f0-9]{40}$/;
// Local history commands cannot use a credential helper. The private Git view drops it.
const CONFIG_KEYS =
  /^(?:user\.(?:name|email)|core\.(?:repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks)|credential\.helper|init\.defaultbranch|remote\..+\.(?:url|fetch)|branch\..+\.(?:remote|merge))$/i;
const GIT_ENV = new Set([
  "GIT_CONFIG_NOSYSTEM",
  "GIT_CONFIG_GLOBAL",
  "GIT_CONFIG_SYSTEM",
  "GIT_ATTR_NOSYSTEM",
  "GIT_TERMINAL_PROMPT",
  "GIT_ALLOW_PROTOCOL",
  "GIT_NO_LAZY_FETCH",
]);
const UNSUPPORTED_POLICY = [
  ".gitleaks.toml",
  ".gitleaksignore",
  ".git/shallow",
  ".git/commondir",
  ".git/info/grafts",
  ".git/info/attributes",
  ".git/objects/info/alternates",
  ".git/objects/info/http-alternates",
];

type Exec = typeof execFileNoThrow;
type Options = {
  repo: string;
  workspace: string;
  binary: string;
  env: NodeJS.ProcessEnv;
};

export type GitleaksComparisonWitness = { scope: string; history: string };
export type PreparedGitleaksComparison = {
  root: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  witness: GitleaksComparisonWitness;
  confirm(): Promise<boolean>;
};

type Source = { root: string; objects: string; identity: string; tips: string[] };
type Git = {
  path: string;
  hash: string;
  run(cwd: string, env: NodeJS.ProcessEnv, args: string[]): Promise<ExecResult>;
};

function digest(values: unknown): string {
  return createHash("sha256").update(JSON.stringify(values)).digest("hex");
}

function searchPath(env: NodeJS.ProcessEnv): string[] {
  const path = (env.PATH ?? env.Path ?? "").split(delimiter);
  return path.every(isAbsolute) ? path : [];
}

function gitLookupNames(env: NodeJS.ProcessEnv, windows: boolean): string[] | undefined {
  if (!windows) return ["git"];
  const extensions = (env.PATHEXT ?? env.Pathext ?? ".COM;.EXE;.BAT;.CMD").toLowerCase().split(";");
  if (!extensions.every((extension) => /^\.[a-z0-9]+$/.test(extension))) return undefined;
  return ["git", ...extensions.map((extension) => `git${extension}`)];
}

function isExecutable(candidate: string): boolean {
  try {
    accessSync(candidate, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function resolveGitPath(env: NodeJS.ProcessEnv): string | undefined {
  const windows = process.platform === "win32";
  const name = windows ? "git.exe" : "git";
  const names = gitLookupNames(env, windows);
  if (!names) return undefined;
  for (const directory of searchPath(env)) {
    const match = names.find((filename) => isExecutable(join(directory, filename)));
    if (!match) continue;
    const path = realpathSync.native(join(directory, match));
    const actual = windows ? basename(path).toLowerCase() : basename(path);
    return match === name && actual === name ? path : undefined;
  }
  return undefined;
}

function bindGit(env: NodeJS.ProcessEnv, execute: Exec): Git | undefined {
  const path = resolveGitPath(env);
  const hash = path && toolHash(path);
  if (!path || !hash) return undefined;
  return {
    path,
    hash,
    run: async (cwd, env, args) => {
      const result = await execute(path, ["-c", "core.fsmonitor=false", ...args], {
        cwd,
        env: { ...env, GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0" },
        timeout: 5_000,
        maxBuffer: 2 * 1024 * 1024,
      });
      return result.stderr.trim() ? { ...result, ok: false } : result;
    },
  };
}

function allowedEnv(env: NodeJS.ProcessEnv): boolean {
  if (searchPath(env).length === 0) return false;
  return Object.entries(env).every(([key, value]) => {
    const name = key.toUpperCase();
    if (name.startsWith("GITLEAKS_")) return false;
    if (!name.startsWith("GIT_")) return true;
    return GIT_ENV.has(name) || (name === "GIT_CONFIG_COUNT" && value === "0");
  });
}

function observedEnv(env: NodeJS.ProcessEnv): string {
  const entries = Object.entries(env).filter(([name]) =>
    /^(?:(?:git|gitleaks)_|path$|pathext$|home$|userprofile$|xdg_config_home$)/i.test(name),
  );
  return digest(entries.sort(([left], [right]) => left.localeCompare(right)));
}

function absent(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT";
  }
}

function directoryIdentity(path: string): string | undefined {
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isDirectory() || stat.ino === 0n) return undefined;
  return digest([realpathSync.native(path), stat.dev.toString(), stat.ino.toString()]);
}

function commits(result: ExecResult, limit: number): string[] | undefined {
  if (!result.ok) return undefined;
  const ids = result.stdout.trim().split(/\r?\n/);
  return ids.length <= limit && ids.every((id) => COMMIT.test(id))
    ? [...new Set(ids)].sort()
    : undefined;
}

async function defaultGitPolicy(
  command: Git,
  root: string,
  env: NodeJS.ProcessEnv,
): Promise<boolean> {
  const git = (args: string[]) => command.run(root, env, args);
  const [config, attributes, system, global] = await Promise.all([
    git(["config", "--name-only", "--null", "--list", "--includes"]),
    git([
      "ls-files",
      "--cached",
      "--others",
      "-z",
      "--",
      ".gitattributes",
      ":(glob)**/.gitattributes",
    ]),
    env.GIT_ATTR_NOSYSTEM === "1" ? undefined : git(["var", "GIT_ATTR_SYSTEM"]),
    git(["var", "GIT_ATTR_GLOBAL"]),
  ]);
  if (!config.ok || !attributes.ok || attributes.stdout !== "") return false;
  const keys = config.stdout.split("\0");
  if (keys.pop() !== "" || keys.pop() !== "core.fsmonitor") return false;
  if (!keys.every((key) => CONFIG_KEYS.test(key))) return false;
  return [system, global].every((result) => {
    if (!result) return true;
    const path = result.stdout.trim();
    return result.ok && (path === "" || (isAbsolute(path) && absent(path)));
  });
}

async function captureSource(
  repo: string,
  env: NodeJS.ProcessEnv,
  command: Git,
): Promise<Source | undefined> {
  const root = realpathSync.native(repo);
  const objects = join(root, ".git", "objects");
  const gitDir = directoryIdentity(join(root, ".git"));
  const objectsId = directoryIdentity(objects);
  if (!gitDir || !objectsId || !UNSUPPORTED_POLICY.every((name) => absent(join(root, name))))
    return undefined;
  const git = (args: string[]) => command.run(root, env, args);
  const [format, shallow, replacements, roots, policy] = await Promise.all([
    git(["rev-parse", "--show-object-format"]),
    git(["rev-parse", "--is-shallow-repository"]),
    git(["for-each-ref", "--format=%(refname)", "refs/replace/"]),
    git(["rev-list", "--no-walk=unsorted", "--all"]),
    defaultGitPolicy(command, root, env),
  ]);
  if (
    !format.ok ||
    format.stdout.trim() !== "sha1" ||
    !shallow.ok ||
    shallow.stdout.trim() !== "false"
  )
    return undefined;
  if (!replacements.ok || replacements.stdout !== "" || !policy) return undefined;
  const tips = commits(roots, MAX_TIPS);
  if (!tips) return undefined;
  return { root, objects, identity: digest([root, gitDir, objectsId]), tips };
}

function frozenEnvironment(options: Options, objects: string, git: Git): NodeJS.ProcessEnv {
  const env = { ...options.env };
  for (const key of Object.keys(env))
    if (/^(?:(?:git|gitleaks)_|path$|pathext$)/i.test(key)) delete env[key];
  return {
    ...env,
    PATH: dirname(git.path),
    ...(process.platform === "win32" && {
      PATHEXT: ".EXE",
      NoDefaultCurrentDirectoryInExePath: "1",
    }),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: join(options.workspace, "absent-git-config"),
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "core.attributesFile",
    GIT_CONFIG_VALUE_0: join(options.workspace, "absent-git-attributes"),
    GIT_ATTR_NOSYSTEM: "1",
    GIT_NO_REPLACE_OBJECTS: "1",
    GIT_NO_LAZY_FETCH: "1",
    GIT_ALLOW_PROTOCOL: "",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OBJECT_DIRECTORY: objects,
  };
}

async function historyDigest(
  git: Git,
  root: string,
  env: NodeJS.ProcessEnv,
  tips: string[],
): Promise<string | undefined> {
  const ids = commits(await git.run(root, env, ["rev-list", ...tips, "--"]), MAX_COMMITS);
  return ids && digest([tips, ids]);
}

function toolHash(binary: string): string | undefined {
  const bytes = readRegularFileBytesIfPresent(realpathSync.native(binary), MAX_BINARY_BYTES);
  return bytes ? createHash("sha256").update(bytes).digest("hex") : undefined;
}

async function prepare(
  options: Options,
  execute: Exec,
): Promise<PreparedGitleaksComparison | undefined> {
  const originalEnv = { ...options.env };
  if (!allowedEnv(originalEnv)) return undefined;
  const git = bindGit(originalEnv, execute);
  if (!git) return undefined;
  const envKey = observedEnv(originalEnv);
  const source = await captureSource(options.repo, originalEnv, git);
  if (!source) return undefined;
  const scanner = await execute(options.binary, ["version"], {
    env: originalEnv,
    timeout: 3_000,
    maxBuffer: 1024,
  });
  // This native release is covered by the fixture that verifies the default log profile.
  if (!scanner.ok || !/^(?:gitleaks version )?8\.30\.1$/.test(scanner.stdout.trim()))
    return undefined;
  const binary = toolHash(options.binary);
  if (!binary) return undefined;
  const root = join(options.workspace, "scope.git");
  const env = frozenEnvironment({ ...options, env: originalEnv }, source.objects, git);
  // This view relies on a healthy local content-addressed object store. Only Git metadata is copied.
  const { GIT_OBJECT_DIRECTORY: _objects, ...initEnv } = env;
  const initialized = await git.run(options.workspace, initEnv, [
    "init",
    "--quiet",
    "--bare",
    "--template=",
    "--object-format=sha1",
    root,
  ]);
  if (!initialized.ok) return undefined;
  const gitVersion = await git.run(root, env, ["--version"]);
  if (!gitVersion.ok || !gitVersion.stdout.startsWith("git version ")) return undefined;
  const history = await historyDigest(git, root, env, source.tips);
  if (!history) return undefined;
  const witness = {
    scope: digest([
      PROFILE,
      source.identity,
      binary,
      scanner.stdout.trim(),
      git.path,
      git.hash,
      gitVersion.stdout.trim(),
    ]),
    history,
  };
  // Inline scanner policy remains native and is part of the captured commit content.
  const { identity, tips } = source;
  const args = [`--log-opts=${GIT_LOG_OPTIONS} ${tips.join(" ")}`];
  const confirm = async () => {
    try {
      if (observedEnv(options.env) !== envKey || toolHash(options.binary) !== binary) return false;
      if (resolveGitPath(options.env) !== git.path || toolHash(git.path) !== git.hash) return false;
      const current = await captureSource(options.repo, { ...options.env }, git);
      if (current?.identity !== identity || JSON.stringify(current.tips) !== JSON.stringify(tips))
        return false;
      return (await historyDigest(git, root, env, tips)) === history;
    } catch {
      return false;
    }
  };
  return { root, env, args, witness, confirm };
}

/** Only the scanner invocation using this private Git view can carry the comparison witness. */
export async function prepareGitleaksComparison(
  options: Options,
  execute = execFileNoThrow,
): Promise<PreparedGitleaksComparison | undefined> {
  try {
    return await prepare(options, execute);
  } catch {
    return undefined;
  }
}
