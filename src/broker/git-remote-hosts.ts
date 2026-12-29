/**
 * kit exec-broker — git network targets for the egress-gate.
 *
 * `git push origin main` names a REMOTE, not a host, so the URL pass in extract.ts never sees
 * it. Under a verified scope the egress-gate resolves those names to the URL git will actually
 * use (`git remote get-url`, which applies `insteadOf` rewrites) and checks that URL's host.
 *
 *   - `git push|fetch|pull|ls-remote|remote update <name>` → the remote's URL (push → push URL).
 *   - an explicit URL argument (`git clone <url>`, `git fetch <url>`) → its host, including the
 *     ssh forms `git@host:org/repo.git` and `ssh://git@host/org/repo.git`.
 *   - no remote argument → the current branch's upstream remote, else `origin`.
 *   - `--all` (fetch / remote update with no names) → every configured remote.
 *
 * A name git cannot resolve is reported in `unresolved`; the gate denies it as an unknown host.
 * Local paths and `file://` URLs carry no host and are skipped. The runner is injectable so the
 * parsing and resolution are tested without a real repository.
 */
import { homedir } from "node:os";
import { resolve } from "node:path";
import { execFileNoThrow } from "../utils/execFileNoThrow.js";
import { shellSplit } from "../utils/shellSplit.js";

/** Runs `git <args>` in `cwd` (no shell); stdout on success, null on any failure. */
export type GitRunner = (args: string[], cwd: string) => Promise<string | null>;

export interface GitTargets {
  /** Lowercased hostnames the git commands would contact. */
  hosts: string[];
  /** Remote names (or remote-shaped arguments) git could not resolve to a URL. */
  unresolved: string[];
}

/** One git network invocation found in a command. */
export interface GitInvocation {
  sub: "push" | "fetch" | "pull" | "ls-remote" | "clone" | "remote-update";
  cwd: string;
  /** True when a preceding `cd`/`-C` could not be resolved statically (fail-closed). */
  cwdUnresolved?: boolean;
  /** Positional arguments after the subcommand (remote or URL first). */
  positionals: string[];
  all: boolean;
}

const GIT_TIMEOUT_MS = 3000;

const defaultRunner: GitRunner = async (args, cwd) => {
  const r = await execFileNoThrow("git", ["-C", cwd, ...args], { timeout: GIT_TIMEOUT_MS });
  return r.ok ? r.stdout.trim() : null;
};

/** git global options that consume the next token. */
const GLOBAL_VALUE_OPTS = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace"]);

/** Subcommand options that consume the next token, so it is never read as a remote. */
const SUB_VALUE_OPTS = new Set([
  "-o",
  "--push-option",
  "--repo",
  "--receive-pack",
  "--exec",
  "--upload-pack",
  "--depth",
  "--deepen",
  "--shallow-since",
  "--shallow-exclude",
  "-j",
  "--jobs",
  "-b",
  "--branch",
  "--origin",
  "--reference",
  "--reference-if-able",
  "--separate-git-dir",
  "--template",
  "--config",
  "--filter",
  "--negotiation-tip",
  "--server-option",
  "--refmap",
  "--recurse-submodules-default",
  "-s",
  "--strategy",
  "-X",
  "--strategy-option",
]);

/** `-u` is `--upload-pack` and `-c` is `--config` for clone/ls-remote only (`push -u` sets upstream). */
const CLONE_VALUE_OPTS = new Set(["-u", "-c"]);

function takesValue(sub: string, tok: string): boolean {
  return (
    SUB_VALUE_OPTS.has(tok) ||
    ((sub === "clone" || sub === "ls-remote") && CLONE_VALUE_OPTS.has(tok))
  );
}

const SUBCOMMANDS = new Set(["push", "fetch", "pull", "ls-remote", "clone"]);

/** Strip surrounding quotes left by a naive split and return argv for one shell segment. */
function tokensOf(segment: string): string[] {
  try {
    return shellSplit(segment);
  } catch {
    return segment.trim().split(/\s+/).filter(Boolean);
  }
}

const SIMPLE_ASSIGN = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/;

function hasDynamicShell(value: string): boolean {
  return value.includes("$") || value.includes("`");
}

function expandDir(
  raw: string,
  baseDir: string,
  vars: ReadonlyMap<string, string>,
  home: string,
): string | null {
  if (!raw || raw === "-") return null;
  let value = raw;
  if (value === "~") value = home;
  else if (/^~[\\/]/.test(value)) value = resolve(home, value.slice(2));
  value = value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (m, a, b) => {
    const key = String(a ?? b);
    return vars.has(key) ? vars.get(key)! : m;
  });
  if (hasDynamicShell(value)) return null;
  return resolve(baseDir, value);
}

/** Record literal `NAME=value` / `export NAME=value` assignments from one segment. */
function recordLiteralVars(tokens: string[], vars: Map<string, string>): number {
  let i = tokens[0] === "export" ? 1 : 0;
  let sawAny = false;
  while (i < tokens.length) {
    const m = SIMPLE_ASSIGN.exec(tokens[i]);
    if (!m) break;
    sawAny = true;
    const [, name, val] = m;
    if (hasDynamicShell(val)) vars.delete(name);
    else vars.set(name, val);
    i++;
  }
  return sawAny ? i : 0;
}

/** Skip git's global options; returns the subcommand index and the effective cwd. */
function skipGlobals(
  tokens: string[],
  start: number,
  cwd: string,
  vars: ReadonlyMap<string, string>,
  home: string,
): { i: number; cwd: string; cwdUnresolved: boolean } {
  let i = start;
  let dir = cwd;
  let cwdUnresolved = false;
  while (i < tokens.length && tokens[i].startsWith("-")) {
    const tok = tokens[i];
    if (tok === "-C" && i + 1 < tokens.length) {
      const next = expandDir(tokens[i + 1], dir, vars, home);
      if (next === null) cwdUnresolved = true;
      else {
        dir = next;
        cwdUnresolved = false;
      }
    }
    i += GLOBAL_VALUE_OPTS.has(tok) ? 2 : 1;
  }
  return { i, cwd: dir, cwdUnresolved };
}

/** Positionals after a subcommand, skipping options and their values. */
function collectArgs(sub: string, tokens: string[]): { positionals: string[]; all: boolean } {
  const positionals: string[] = [];
  let all = false;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === "--") {
      positionals.push(...tokens.slice(i + 1));
      break;
    }
    if (tok === "--all") all = true;
    if (!tok.startsWith("-")) positionals.push(tok);
    else if (takesValue(sub, tok)) i++;
  }
  return { positionals, all };
}

/** Parse one shell segment into a git network invocation, or null. */
function parseSegment(
  tokens: string[],
  cwd: string,
  inheritedUnresolved: boolean,
  vars: ReadonlyMap<string, string>,
  home: string,
): GitInvocation | null {
  const gi = tokens.findIndex((t) => /(^|[\\/])git(\.exe)?$/i.test(t));
  if (gi < 0) return null;
  const g = skipGlobals(tokens, gi + 1, cwd, vars, home);
  const word = tokens[g.i];
  let rest = tokens.slice(g.i + 1);
  let sub: GitInvocation["sub"];
  if (SUBCOMMANDS.has(word)) sub = word as GitInvocation["sub"];
  else if (word === "remote" && rest[0] === "update") {
    sub = "remote-update";
    rest = rest.slice(1);
  } else return null;
  const { positionals, all } = collectArgs(sub, rest);
  const cwdUnresolved = inheritedUnresolved || g.cwdUnresolved;
  return {
    sub,
    cwd: g.cwd,
    ...(cwdUnresolved ? { cwdUnresolved: true } : {}),
    positionals,
    all: all || (sub === "remote-update" && !positionals.length),
  };
}

/** A redirection operator and an unquoted target at the start of a word: `2>&1`, `> out`, `&>log`. */
const REDIRECTION = /^(?:\d*|&)(?:>>?|<)(?:&(?:\d+|-)|\s*[^\s&|;<>'"`$\\]+)(?=$|[\s;&|])/;

/**
 * The command without its redirections (`2>&1`, `> out.txt`, `2>/dev/null`, `&> log`, `< in`). The
 * `&` of `2>&1` is not a separator and a redirection target is not a git argument (kit-research
 * `trail-of-bits-skills-vs-kit`). Only a redirection outside quotes, at the start of a word, with a
 * plain target is removed: anything else stays, so the gate reads it as before and fails closed.
 */
export function stripRedirections(command: string): string {
  let out = "";
  let i = 0;
  while (i < command.length) {
    const kept = keptSpan(command, i);
    if (kept > 0) {
      out += command.slice(i, i + kept);
      i += kept;
      continue;
    }
    const dropped = redirectionAt(command, i);
    if (dropped > 0) i += dropped;
    else out += command[i++];
  }
  return out;
}

/**
 * The length of a quoted string or an escaped character that starts at `i`, kept whole; 0 when
 * none starts there. An unclosed quote runs to the end of the command.
 */
function keptSpan(command: string, i: number): number {
  const c = command[i];
  if (c === "\\") return Math.min(2, command.length - i);
  if (c !== "'" && c !== '"') return 0;
  let j = i + 1;
  while (j < command.length && command[j] !== c) j += c === '"' && command[j] === "\\" ? 2 : 1;
  return Math.min(j + 1, command.length) - i;
}

/** The length of a redirection at the start of a word at `i`; 0 when none is there. */
function redirectionAt(command: string, i: number): number {
  if (i > 0 && !/\s/.test(command[i - 1])) return 0;
  return REDIRECTION.exec(command.slice(i))?.[0].length ?? 0;
}

interface DirState {
  cwd: string;
  unresolved: boolean;
}

function updateDirState(
  tokens: string[],
  state: DirState,
  vars: ReadonlyMap<string, string>,
  home: string,
): boolean {
  const cmd = tokens[0];
  if (cmd === "pushd" || cmd === "popd") {
    state.unresolved = true;
    return true;
  }
  if (cmd !== "cd") return false;
  const target = tokens.slice(1).find((t) => !t.startsWith("-") || t === "-");
  if (!target) {
    state.cwd = home;
    state.unresolved = false;
    return true;
  }
  const next = expandDir(target, state.cwd, vars, home);
  if (next === null) state.unresolved = true;
  else {
    state.cwd = next;
    state.unresolved = false;
  }
  return true;
}

/** Every git network invocation in a shell command (split on shell separators). */
export function findGitNetworkCommands(command: string, cwd: string): GitInvocation[] {
  const out: GitInvocation[] = [];
  const home = homedir();
  const vars = new Map<string, string>();
  const state: DirState = { cwd, unresolved: false };
  const parts = stripRedirections(command).split(/(&&|\|\||[;\n|&])/);
  for (let i = 0; i < parts.length; i += 2) {
    const tokens = tokensOf(parts[i]);
    if (tokens.length === 0) continue;
    recordLiteralVars(tokens, vars);
    const sep = parts[i + 1] ?? "";
    if (updateDirState(tokens, state, vars, home)) continue;
    const inv = parseSegment(tokens, state.cwd, state.unresolved, vars, home);
    if (inv) out.push(inv);
    if (sep === "|") state.unresolved = false;
  }
  return out;
}

/** True when the argument is a URL or scp-like address rather than a remote name. */
export function isGitUrl(arg: string): boolean {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg)) return true;
  // scp-like `[user@]host:path`: a colon before any slash, and not a Windows drive (`C:\`).
  const colon = arg.indexOf(":");
  if (colon <= 1) return false;
  const slash = arg.search(/[\\/]/);
  return slash === -1 || colon < slash;
}

/** True when the argument is a local path (no network). */
function isLocalPath(arg: string): boolean {
  return /^(\.{1,2}([\\/]|$)|[\\/~]|[a-z]:[\\/])/i.test(arg) || /^file:/i.test(arg);
}

/** The host of a git URL (`https://`, `ssh://`, `git://`, scp-like); null for local or garbage. */
export function gitUrlHost(url: string): string | null {
  if (isLocalPath(url)) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) {
    try {
      const h = new URL(url).hostname.replace(/^\[|\]$/g, "");
      return h ? h.toLowerCase() : null;
    } catch {
      return null;
    }
  }
  const m = /^(?:[^@/\\]+@)?(\[[^\]]+\]|[^:/\\]+):/.exec(url);
  return m ? m[1].replace(/^\[|\]$/g, "").toLowerCase() : null;
}

/** The remote the current branch tracks, else `origin`. */
async function defaultRemote(cwd: string, run: GitRunner): Promise<string> {
  const branch = await run(["symbolic-ref", "-q", "--short", "HEAD"], cwd);
  if (!branch) return "origin";
  const remote = await run(["config", "--get", `branch.${branch}.remote`], cwd);
  return remote || "origin";
}

/** The remote names / URLs one invocation targets. */
async function targetsOf(inv: GitInvocation, run: GitRunner): Promise<string[]> {
  if (inv.cwdUnresolved && inv.sub !== "clone") {
    return inv.positionals.length > 0 ? [inv.positionals[0]] : ["origin"];
  }
  if (inv.all) {
    const list = await run(["remote"], inv.cwd);
    return list ? list.split(/\r?\n/).filter(Boolean) : ["origin"];
  }
  if (inv.sub === "remote-update") return inv.positionals;
  if (inv.positionals.length > 0) return [inv.positionals[0]];
  return inv.sub === "clone" ? [] : [await defaultRemote(inv.cwd, run)];
}

/** Resolve one target to a host: "" for a host-less target, null when unresolvable. */
async function resolveTarget(
  target: string,
  inv: GitInvocation,
  run: GitRunner,
): Promise<string | null> {
  if (target === "." || isLocalPath(target)) return "";
  if (isGitUrl(target)) return gitUrlHost(target) ?? "";
  if (inv.sub === "clone") return ""; // clone's first positional that is not a URL is a local path
  if (inv.cwdUnresolved) return null;
  const args = ["remote", "get-url", ...(inv.sub === "push" ? ["--push"] : []), target];
  const url = await run(args, inv.cwd);
  if (!url) return null;
  return gitUrlHost(url) ?? "";
}

/**
 * The hosts the git network commands in `command` would contact, resolving remote names in the
 * repository at `cwd` (or the `-C` directory). Names git cannot resolve land in `unresolved`.
 */
export async function resolveGitTargets(
  command: string,
  cwd: string,
  run: GitRunner = defaultRunner,
): Promise<GitTargets> {
  const hosts = new Set<string>();
  const unresolved = new Set<string>();
  for (const inv of findGitNetworkCommands(command, cwd)) {
    for (const target of await targetsOf(inv, run)) {
      const host = await resolveTarget(target, inv, run);
      if (host === null) unresolved.add(target);
      else if (host) hosts.add(host);
    }
  }
  return { hosts: [...hosts].sort(), unresolved: [...unresolved].sort() };
}
