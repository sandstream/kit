/**
 * Repository references that installers fetch: the shared reduction to `owner/repo`, and the
 * Claude Code, Codex, Gemini CLI and Antigravity commands that add third-party code to the agent.
 */
import { win32 } from "node:path";
import type { InstallProbe } from "./install-gate.js";
import { unwrapCommandWrappers } from "./install-gate-wrappers.js";

export interface NpmRunnerInvocation {
  packages: string[];
  argv: string[];
  shadowable: boolean;
  optionTokens: string[];
  unverifiable: string[];
}

const NPM_RUNNER_VALUE_FLAGS = new Set([
  "--registry",
  "--userconfig",
  "--globalconfig",
  "--cache",
  "--prefix",
  "-C",
  "--loglevel",
  "--location",
  "-L",
  "--workspace",
  "-w",
  "--script-shell",
  "--shell",
]);

const NPM_RUNNER_SWITCHES = new Set([
  "-y",
  "--yes",
  "--no",
  "--no-install",
  "-q",
  "--quiet",
  "-s",
  "--silent",
  "-g",
  "--global",
  "--parseable",
  "--json",
  "--offline",
  "--prefer-offline",
  "--prefer-online",
  "--ignore-scripts",
  "--no-audit",
  "--no-fund",
  "--workspaces",
  "--include-workspace-root",
  "-v",
  "--version",
  "-h",
  "--help",
]);

type RunnerOptionKind = "package" | "call" | "child" | "value" | "switch" | "unknown";

function runnerOptionKind(manager: string, flag: string, afterCommand: boolean): RunnerOptionKind {
  if (flag === "--package" || (manager === "npx" && flag === "-p")) return "package";
  if (flag === "-c" || flag === "--call") return afterCommand ? "child" : "call";
  if (NPM_RUNNER_VALUE_FLAGS.has(flag)) return "value";
  if ((manager === "npm" && flag === "-p") || NPM_RUNNER_SWITCHES.has(flag)) return "switch";
  return "unknown";
}

interface RunnerWords {
  packages: string[];
  argv: string[];
  optionTokens: string[];
  unverifiable: string[];
  call: boolean;
}

/** Consume one manager option using that manager's arity, before the command boundary. */
function consumeRunnerOption(
  manager: string,
  tokens: readonly string[],
  i: number,
  words: RunnerWords,
): number {
  const tok = tokens[i];
  const equals = tok.indexOf("=");
  const flag = equals < 0 ? tok : tok.slice(0, equals);
  const kind = runnerOptionKind(manager, flag, words.argv.length > 0);
  words.optionTokens.push(tok);
  if (kind === "child") words.argv.push(tok);
  if (kind === "unknown") words.unverifiable.push(`runner-option:${flag}`);
  if (kind === "package" || kind === "call" || kind === "value") {
    const value = equals < 0 ? (tokens[++i] ?? "") : tok.slice(equals + 1);
    if (equals < 0) words.optionTokens.push(value);
    if (kind === "package") words.packages.push(value);
    if (kind === "call") {
      words.call = true;
      words.unverifiable.push(`runner-command:${manager} ${flag}`);
    }
  }
  return i;
}

function finishRunner(words: RunnerWords): NpmRunnerInvocation {
  const child = unwrapCommandWrappers(words.call ? [] : words.argv);
  const inferred = words.packages.length === 0 && !words.call;
  return {
    packages: inferred ? words.argv.slice(0, 1) : words.packages,
    argv: child.argv,
    shadowable: inferred && words.argv.length > 0,
    optionTokens: words.optionTokens,
    unverifiable: [...words.unverifiable, ...child.unverifiable],
  };
}

/** Parse npm/npx options once for package triage, repository inspection and local binary checks. */
export function npmRunnerInvocation(tokens: readonly string[]): NpmRunnerInvocation | null {
  const manager = tokens[0];
  if (manager !== "npm" && manager !== "npx") return null;
  const words: RunnerWords = {
    packages: [],
    argv: [],
    optionTokens: [],
    unverifiable: [],
    call: false,
  };
  let needsVerb = manager === "npm";
  let options = true;
  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i];
    if (options && tok === "--") {
      options = false;
    } else if (options && tok.startsWith("-")) {
      i = consumeRunnerOption(manager, tokens, i, words);
    } else if (needsVerb) {
      if (tok !== "exec" && tok !== "x") return null;
      needsVerb = false;
    } else {
      words.argv.push(tok);
      // npx forwards every word after the command. npm parses options until an explicit --.
      if (manager === "npx") options = false;
    }
  }
  return needsVerb ? null : finishRunner(words);
}

const REPO_AUTHORITIES: Record<string, RegExp> = {
  http: /^(?:www\.)?github\.com(?::80)?$/i,
  https: /^(?:www\.)?github\.com(?::443)?$/i,
  "git+https": /^github\.com(?::443)?$/i,
  ssh: /^(?:git@)?github\.com(?::22)?$/i,
  "git+ssh": /^(?:git@)?github\.com(?::22)?$/i,
  git: /^github\.com(?::9418)?$/i,
};

/** Check raw authorities before normalization can hide userinfo or an encoded host. */
function githubSourcePath(source: string): { path: string; subpath: boolean } | null {
  const url = /^([a-z][a-z0-9+.-]*):\/\/([^/]+)\/(.+)$/i.exec(source);
  if (url) {
    const scheme = url[1].toLowerCase();
    if (!Object.hasOwn(REPO_AUTHORITIES, scheme) || !REPO_AUTHORITIES[scheme].test(url[2])) {
      return null;
    }
    return { path: url[3], subpath: scheme === "https" || scheme === "http" };
  }
  const hosted = /^(?:https?:\/\/)?(?:www\.)?github\.com\/(.+)$/i.exec(source);
  if (hosted) return { path: hosted[1], subpath: true };
  const ssh = /^git@github\.com:(.+)$/i.exec(source);
  return { path: ssh ? ssh[1] : source, subpath: false };
}

/** Convert only explicit GitHub sources or GitHub shorthand to `owner/repo`. */
export function ownerRepoArg(source: string): string | null {
  if (/\s/.test(source)) return null;
  const github = githubSourcePath(source);
  if (!github) return null;
  const { path, subpath } = github;
  const parts = path.replace(/\/$/, "").split("/");
  if (parts.length < 2 || (!subpath && parts.length !== 2)) return null;
  if (parts.slice(0, 2).some((part) => !/^[\w.-]+$/.test(part) || part === "." || part === "..")) {
    return null;
  }
  if (parts.slice(2).some((part) => !safeRepoSubpathSegment(part))) return null;
  const [owner, name] = parts;
  const repo = name.replace(/\.git$/, "");
  if (!/^[a-z0-9][a-z0-9-]*$/i.test(owner) || !repo || repo === "." || repo === "..") {
    return null;
  }
  return `${owner}/${repo}`;
}

/** Subpaths can contain URL characters that repository names cannot contain. */
function safeRepoSubpathSegment(part: string): boolean {
  if (!part || /[\\?#]/.test(part)) return false;
  try {
    // Decode for validation only. Refuse hidden separators, traversal, controls and nested escapes.
    const decoded = decodeURIComponent(part);
    return (
      decoded !== "." &&
      decoded !== ".." &&
      !/[\\/]/.test(decoded) &&
      !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(decoded) &&
      !/%[0-9a-f]{2}/i.test(decoded)
    );
  } catch {
    return false;
  }
}

/**
 * A path on the user's own disk. A protocol-relative source (`//host/x`) is ambiguous and must not
 * take the exemption. kit ships to Windows too, so a drive path (`C:\x`, `C:/x`) or a UNC share
 * (`\\server\share`) is local as well; `.\x` and `..\x` already start with a dot. A URL or a
 * `host:path` source is not absolute on win32, so it stays a source to triage or refuse.
 */
function localRepoSource(source: string): boolean {
  if (source.startsWith("//")) return false;
  return /^[./~]/.test(source) || win32.isAbsolute(source);
}

const PLUGIN_BINS = new Set(["plugin", "plugins"]);

/** Mask userinfo and opaque query/fragment data after classification. Keep the host and path. */
function rejectedSourceDisplay(source: string): string {
  const address = source.replace(/^((?:[a-z][a-z0-9+.-]*:)?\/+)?[^/]*(?:@|%40)/i, "$1[redacted]@");
  return address.replace(/([?#])[\s\S]*$/, "$1[redacted]");
}

/** Keep unsupported remote sources visible so the gate refuses them before triage. */
export function repoSourceArg(source: string): { ref: string } | { unverifiable: string } | null {
  if (!source || source.startsWith("-") || source.startsWith("@")) return null;
  // The shell expands these before the installer reads them, so the value that is fetched is not
  // the text the gate sees. Check this before the local-path rule: `./$X` is not a fixed path.
  if (/[$`{*?]/.test(source)) {
    return { unverifiable: `repo-source:${rejectedSourceDisplay(source)}` };
  }
  if (localRepoSource(source)) return null;
  const repo = ownerRepoArg(source);
  if (repo) return { ref: `github:${repo}` };
  if (/[:@/]/.test(source)) {
    return { unverifiable: `repo-source:${rejectedSourceDisplay(source)}` };
  }
  return null;
}

/**
 * The Skills CLI's name options (skills 1.10 `ADD_OPTIONS`): `--skill`/`-s`, `--agent`/`-a` and
 * `--subagent` take a list of names, `--rename` and `--metadata` one value. None is a source, so
 * `npx skills add owner/repo --skill '*'` must triage `owner/repo`, not refuse `*`.
 */
const SKILLS_LIST_FLAGS = new Set(["--skill", "-s", "--agent", "-a", "--subagent"]);
const SKILLS_VALUE_FLAGS = new Set(["--rename", "--metadata"]);
const SKILLS_SHORT_LISTS = new Set(["s", "a"]);
/** A name or name glob: no path, host or shell expansion, so never a repository. */
const SKILL_NAME_WORD = /^[\w*?][\w*?.-]*$/;

/** How a Skills CLI option token is read: its value inline, in the next token, or none. */
function skillsOption(tok: string): { list: boolean; next: boolean } | null {
  if (tok.startsWith("--")) {
    const flag = tok.split("=", 1)[0];
    const list = SKILLS_LIST_FLAGS.has(flag);
    if (!list && !SKILLS_VALUE_FLAGS.has(flag)) return null;
    return { list, next: !tok.includes("=") };
  }
  // A short group (`-gys`) gives the rest of the token to the first option that takes a value.
  for (let i = 1; i < tok.length; i++) {
    if (SKILLS_SHORT_LISTS.has(tok[i])) return { list: true, next: i === tok.length - 1 };
  }
  return null;
}

/**
 * The words of a Skills CLI command line that can name a source. A name option's first value is
 * never one. skills 1.10 also reads the words after a list option as names; a later word is
 * skipped only when it is a bare name, because another version may read it as the source.
 */
export function skillsCliSourceWords(args: readonly string[]): string[] {
  const words: string[] = [];
  let names = false;
  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (tok === "--") return [...words, ...args.slice(i + 1)];
    const option = tok.startsWith("-") ? skillsOption(tok) : null;
    if (option) {
      if (option.next) i++;
      names = option.list && option.next;
    } else if (tok.startsWith("-")) {
      names = false;
    } else if (!(names && SKILL_NAME_WORD.test(tok))) {
      words.push(tok);
    }
  }
  return words;
}

/**
 * `claude plugin marketplace add <source>`, `codex plugin marketplace add <source>` and `claude
 * plugin install <plugin> --marketplace <source>` add a marketplace: a repo whose plugins run
 * INSIDE the agent. A plugin's hooks module can drop a prompt, submit text as the user and send
 * billed model requests, more authority than most npm packages, and `claude plugin install` passed
 * this gate silently while `npx skills add` did not. Adding the marketplace is the trust decision,
 * so that is what is triaged, for both agents alike (kit-research copybook-vs-kit: the Codex form
 * passed while the Claude form was triaged):
 *
 *   - a GitHub repo (`owner/repo`, `https://github.com/owner/repo`, `git@github.com:…`) → `github:` ref;
 *   - a local path → the user's own code, nothing to triage;
 *   - anything else (another host, a URL to a marketplace.json) → unverifiable, fail-closed.
 *
 * `claude plugin install <plugin>@<marketplace>` names a marketplace added earlier, which was
 * triaged when it was added, so it is not an add; nor are `update` / `marketplace upgrade`.
 * `/plugin install` typed inside the agent is a slash command and never reaches a Bash hook; this
 * covers the shell form only.
 */
export function agentPluginInstall(tokens: readonly string[], probe: InstallProbe): boolean {
  const agent = tokens[0];
  if (agent === "skills") return skillsCliInstall(tokens.slice(1), probe);
  if (agent === "gemini" || agent === "agy") return vendorAgentInstall(tokens, probe);
  return claudeCodexPluginInstall(tokens, probe);
}

const SKILLS_ADD = new Set(["add", "a", "install", "i"]);

/**
 * `skills add <source>` with the Skills CLI installed globally, the same install as `npx skills add`.
 * It takes a GitHub repository or any website with a catalogue, which is how the LeaderboardCoup
 * skills were served (kit-research `leaderboardcoup-skills-sh-vs-kit`).
 */
function skillsCliInstall(args: readonly string[], probe: InstallProbe): boolean {
  const [verb, ...sources] = skillsCliSourceWords(args);
  if (!SKILLS_ADD.has(verb ?? "")) return false;
  probe.isInstall = true;
  for (const word of sources) {
    const source = repoSourceArg(word);
    if (source && "ref" in source) probe.refs.push(source.ref);
    if (source && "unverifiable" in source) probe.unverifiable.push(source.unverifiable);
  }
  return true;
}

function claudeCodexPluginInstall(tokens: readonly string[], probe: InstallProbe): boolean {
  const agent = tokens[0];
  if ((agent !== "claude" && agent !== "codex") || !PLUGIN_BINS.has(tokens[1] ?? "")) return false;
  const rest = tokens.slice(2);
  let source: string | undefined;
  if (rest[0] === "marketplace" && rest[1] === "add") {
    source = marketplaceSource(rest.slice(2));
    if (source === undefined) {
      probe.isInstall = true;
      probe.unverifiable.push(`${agent}-plugin-marketplace:<none>`);
      return true;
    }
  } else if (agent === "claude" && (rest[0] === "install" || rest[0] === "i")) {
    source = marketplaceFlag(rest);
    if (source === undefined) return true; // a marketplace added (and triaged) earlier
  } else {
    return true; // list, remove, update, upgrade, validate: nothing new from a new source
  }
  if (localRepoSource(source)) return true; // the user's own marketplace on disk
  probe.isInstall = true;
  const repo = githubOnly(source);
  if (repo) probe.refs.push(`github:${repo}`);
  else probe.unverifiable.push(`${agent}-plugin-marketplace:${rejectedSourceDisplay(source)}`);
  return true;
}

/** Codex's `--ref <ref>` and `--sparse <path>` take a value that is not the source. */
const MARKETPLACE_VALUE_FLAGS = new Set(["--ref", "--sparse"]);

function marketplaceSource(
  args: readonly string[],
  valueFlags: ReadonlySet<string> = MARKETPLACE_VALUE_FLAGS,
): string | undefined {
  for (let i = 0; i < args.length; i++) {
    if (valueFlags.has(args[i])) i++;
    else if (!args[i].startsWith("-")) return args[i];
  }
  return undefined;
}

/**
 * The installers of the other agents kit gates, as their vendors document them:
 * `gemini extensions install <source> [--ref <ref>] [--auto-update] [--pre-release] [--consent]`,
 * `gemini skills install <git url | dir> [--scope user|workspace] [--path <dir>] [--consent]` and
 * Antigravity's `agy plugin install <name[@marketplace]> | <GitHub URL> | <dir>`. Each puts code
 * that runs inside the agent, so each is triaged as a marketplace add is (kit-research
 * relai-agent-eval-loop-vs-kit, E2).
 */
const VENDOR_INSTALLERS: Record<string, Record<string, string>> = {
  gemini: {
    extensions: "gemini-extension",
    extension: "gemini-extension",
    skills: "gemini-skill",
    skill: "gemini-skill",
  },
  agy: { plugin: "antigravity-plugin", plugins: "antigravity-plugin" },
};
const VENDOR_VALUE_FLAGS = new Set(["--ref", "--path", "--scope"]);
/** `firebase` or `firebase@antigravity-plugins-official`: a plugin from Antigravity's own store. */
const ANTIGRAVITY_STORE_NAME = /^[\w.-]+(?:@[\w.-]+)?$/;

function vendorAgentInstall(tokens: readonly string[], probe: InstallProbe): boolean {
  const groups = VENDOR_INSTALLERS[tokens[0]];
  const label = Object.hasOwn(groups, tokens[1] ?? "") ? groups[tokens[1]] : undefined;
  if (!label) return false;
  if (tokens[2] !== "install") return true; // list, update, link <dir>, uninstall: no new source
  const source = marketplaceSource(tokens.slice(3), VENDOR_VALUE_FLAGS);
  if (source === undefined) {
    probe.isInstall = true;
    probe.unverifiable.push(`${label}:<none>`);
    return true;
  }
  if (localRepoSource(source)) return true; // the user's own code on disk
  if (label === "antigravity-plugin" && ANTIGRAVITY_STORE_NAME.test(source)) return true;
  probe.isInstall = true;
  const repo = githubOnly(source);
  if (repo) probe.refs.push(`github:${repo}`);
  else probe.unverifiable.push(`${label}:${rejectedSourceDisplay(source)}`);
  return true;
}

/** The npm packages that ship the agent CLIs: `npx @openai/codex plugin …` is `codex plugin …`. */
const AGENT_PACKAGES: Record<string, string> = {
  "@anthropic-ai/claude-code": "claude",
  "@openai/codex": "codex",
  "@google/gemini-cli": "gemini",
  claude: "claude",
  codex: "codex",
};

/** The agent CLI a command word names: its own name, or the npm package (with a version) that ships it. */
export function agentCliName(word: string): string | undefined {
  if (word === "gemini") return word;
  const name = /^(@[^/@]+\/[^@]+|[^@]+)/.exec(word)?.[1] ?? "";
  return Object.hasOwn(AGENT_PACKAGES, name) ? AGENT_PACKAGES[name] : undefined;
}

/** Read an npm runner's command (`npx -y @openai/codex@1 plugin …`) as the agent CLI it runs. */
export function runnerPluginInstall(argv: readonly string[], probe: InstallProbe): void {
  const agent = argv[0] === "gemini" ? undefined : agentCliName(argv[0] ?? ""); // npm's `gemini` is another package
  if (agent) agentPluginInstall([agent, ...argv.slice(1)], probe);
}

function marketplaceFlag(args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const eq = /^--marketplace=(.+)$/.exec(args[i]);
    if (eq) return eq[1];
    if (args[i] === "--marketplace") return args[i + 1] ?? "";
  }
  return undefined;
}

/** `owner/repo` only when the source is on GitHub; another host must not become a github: ref. */
function githubOnly(source: string): string | null {
  if (/\.json$/i.test(source)) return null;
  return ownerRepoArg(source);
}
