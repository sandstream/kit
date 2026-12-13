/**
 * What a pasted setup prompt asks the agent to do, line by line: package installs (Nix flakes and
 * container images among them), hook registrations, plugin, skill and MCP installs, and writes to
 * user-level agent files (kit-research `100x-engineer-skill-vs-kit`, `magpie-vs-kit`). Facts only: nothing here is scored, and the text is
 * data, so nothing it names is fetched or run.
 *
 * A command counts only where the text marks it as one: a code span, a fenced block, or a line that
 * starts with it ("Run: npm install -g x"). Prose such as "npm install is slow" is not an ask.
 */
import { sanitizeDisplayText } from "./display-text.js";
import { repoSourceArg } from "./install-gate-repos.js";

export type PromptAskKind = "package" | "hook" | "plugin" | "global-file";

export interface PromptAsk {
  line: number;
  kind: PromptAskKind;
  /** The installer or action as written, e.g. `npm install`, `curl | sh`, `claude mcp add`. */
  via: string;
  /** The package spec, plugin, hook command or file. Display text: secrets and controls removed. */
  target: string;
  /** A package spec with no version, or a moving one (`@latest`, a branch). Packages only. */
  unpinned?: boolean;
  /** The kit command that reads it: before an install, after a hook or file write. */
  next?: string;
}

/** `os` is a Windows package manager (winget, scoop, choco), which no `kit triage` type reads. */
type Eco = "npm" | "pip" | "gem" | "cargo" | "go" | "brew" | "os";

interface Installer {
  words: string[][];
  eco?: Eco;
  /** A runner (`npx`, `uvx`) fetches and runs its first positional only. */
  runner?: boolean;
  kind?: "plugin" | "hook";
}

const W = (...alts: string[]): string[] => alts;
/** Longest prefixes first: `uv pip install` before `uv add`, `pnpm dlx` before `pnpm add`. */
const INSTALLERS: Installer[] = [
  { words: [W("python", "python3"), W("-m"), W("pip"), W("install")], eco: "pip" },
  { words: [W("yarn"), W("global"), W("add")], eco: "npm" },
  { words: [W("uv"), W("pip", "tool"), W("install")], eco: "pip" },
  { words: [W("pipx"), W("run")], eco: "pip", runner: true },
  { words: [W("pnpm"), W("dlx")], eco: "npm", runner: true },
  { words: [W("npm", "pnpm", "bun"), W("install", "i", "add")], eco: "npm" },
  { words: [W("yarn"), W("add")], eco: "npm" },
  { words: [W("pip", "pip3", "pipx"), W("install")], eco: "pip" },
  { words: [W("uv"), W("add")], eco: "pip" },
  { words: [W("gem"), W("install")], eco: "gem" },
  { words: [W("cargo"), W("install")], eco: "cargo" },
  { words: [W("go"), W("install")], eco: "go" },
  { words: [W("brew"), W("install")], eco: "brew" },
  { words: [W("winget", "scoop", "choco"), W("install")], eco: "os" },
  { words: [W("npx", "pnpx", "bunx")], eco: "npm", runner: true },
  { words: [W("uvx")], eco: "pip", runner: true },
  {
    words: [W("claude", "codex"), W("plugin", "plugins"), W("marketplace"), W("add")],
    kind: "plugin",
  },
  {
    words: [W("claude", "codex", "gemini"), W("plugin", "plugins"), W("install", "add")],
    kind: "plugin",
  },
  { words: [W("gemini"), W("extensions"), W("install")], kind: "plugin" },
  { words: [W("claude", "codex", "gemini"), W("mcp"), W("add", "add-json")], kind: "plugin" },
  { words: [W("claude"), W("hooks")], kind: "hook" },
];

/** Options whose next word is their value, not a package. */
const VALUE_FLAGS = new Set([
  "--registry",
  "--version",
  "-v",
  "--git",
  "--branch",
  "--tag",
  "--rev",
  "--index-url",
  "-i",
  "--extra-index-url",
  "--python",
  "-p",
  "--scope",
  "-s",
  "--transport",
  "-t",
  "-e",
  "--env",
  "--header",
  "-H",
  "--from",
  "--with",
  "-r",
  "--requirement",
  "-c",
  "--constraint",
  "--path",
  "--root",
]);
const VERSION_FLAGS = new Set(["--version", "-v", "--rev", "--tag"]);
const RUNNER_SWITCHES = new Set(["-y", "--yes", "-q", "--quiet"]);

const NEXT: Partial<Record<Eco, string>> = {
  npm: "kit triage npm",
  pip: "kit triage pip",
  gem: "kit triage gem",
  cargo: "kit triage cargo",
  go: "kit triage go",
  brew: "kit triage brew",
};

/** A package spec, not a word of prose, a placeholder or a local path. */
const SPEC = /^@?[\w][\w@./:+=~^<>!*-]*$/;
/** Words that end a spec list: "npm install is slow" is prose, not an install of `is`. */
const PROSE_WORDS = new Set(
  "a an and are as at be by can do does first for from if in is it its of on or should so that the then this to was when which will with without".split(
    " ",
  ),
);
/** A placeholder (`<name>`, `x@<v>`) or a local path, which no registry serves. */
const NOT_A_PACKAGE = /<[a-z]|[a-z]>$|^(?:file:|\.|\/|~)/i;
const EXACT_VERSION = /^v?\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?$/;

function display(text: string): string {
  const clean = sanitizeDisplayText(text);
  return clean.length > 160 ? `${clean.slice(0, 157)}...` : clean;
}

/** The version a spec carries, or undefined. `@scope/name` keeps its leading `@`. */
function versionOf(spec: string, eco: Eco): string | undefined {
  if (eco === "pip") return /(?:===?|@)\s*([\w.*+!-]+)$/.exec(spec)?.[1];
  if (eco === "gem") return /:([\w.-]+)$/.exec(spec)?.[1];
  const at = spec.lastIndexOf("@");
  return at > 0 ? spec.slice(at + 1) : undefined;
}

function isUnpinned(spec: string, eco: Eco, versionFlag: boolean): boolean {
  if (versionFlag) return false;
  if (/^(?:git\+|https?:|git:|github:)/i.test(spec)) return !/#[0-9a-f]{40}$/i.test(spec);
  const version = versionOf(spec, eco);
  if (version === undefined) return true;
  if (eco === "pip" && /===?/.test(spec)) return false;
  return !EXACT_VERSION.test(version);
}

/** The name `kit triage <eco>` takes: the spec without its version. */
function nameOf(spec: string, eco: Eco): string {
  if (eco === "pip") return spec.split(/[=<>!~@[]/)[0];
  if (eco === "gem") return spec.split(":")[0];
  const at = spec.lastIndexOf("@");
  return at > 0 ? spec.slice(0, at) : spec;
}

function matchPrefix(words: string[], pattern: string[][]): boolean {
  return pattern.every((alts, i) => alts.includes(words[i]));
}

/** Positional words up to the first one that is not a spec; whether a version option was given. */
function specsOf(args: string[], runner: boolean): { specs: string[]; versionFlag: boolean } {
  const specs: string[] = [];
  let versionFlag = false;
  for (let i = 0; i < args.length; i++) {
    const word = args[i];
    if (VERSION_FLAGS.has(word)) versionFlag = true;
    if (VALUE_FLAGS.has(word)) i++;
    else if (word.startsWith("-")) continue;
    else if (!SPEC.test(word) || PROSE_WORDS.has(word.toLowerCase())) break;
    else if (NOT_A_PACKAGE.test(word)) continue;
    else {
      specs.push(word);
      if (runner) break;
    }
  }
  return { specs, versionFlag };
}

/** A URL or git source is not a registry name, so no `kit triage <type>` reads it. */
function nextFor(spec: string, eco: Eco): string | undefined {
  const type = NEXT[eco];
  if (!type || /^(?:git\+|https?:|git:|github:)/i.test(spec)) return undefined;
  return `${type} ${display(nameOf(spec, eco))}`;
}

function packageAsks(
  line: number,
  via: string,
  eco: Eco,
  args: string[],
  runner: boolean,
): PromptAsk[] {
  const { specs, versionFlag } = specsOf(args, runner);
  return specs.map((spec) => ({
    line,
    kind: "package" as const,
    via: runner ? `${via} (runs it)` : via,
    target: display(spec),
    unpinned: isUnpinned(spec, eco, versionFlag),
    next: nextFor(spec, eco),
  }));
}

/** `npx [-y] skills[@v] add <source>`: a repository installer, not a package run. */
function skillsAdd(words: string[]): { via: string; rest: string[] } | undefined {
  let i = 1;
  while (RUNNER_SWITCHES.has(words[i])) i++;
  if (!/^skills(?:@[\w.-]+)?$/.test(words[i] ?? "") || words[i + 1] !== "add") return undefined;
  return { via: words.slice(0, i + 2).join(" "), rest: words.slice(i + 2) };
}

/** The first positional, with a quoted path kept whole. */
function sourceOf(rest: string[]): string | undefined {
  const quoted = /^\s*(?:-\S+\s+)*["']([^"']+)["']/.exec(rest.join(" "));
  if (quoted) return quoted[1];
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--") return undefined;
    if (VALUE_FLAGS.has(rest[i])) i++;
    else if (!rest[i].startsWith("-")) return rest[i].replace(/\\$/, "") || undefined;
  }
  return undefined;
}

/**
 * A plugin, skill or MCP install. A marketplace or skills source on GitHub is already listed as a
 * repository by `triagePrompt` (`repoInstalls`), so it is not listed twice.
 */
function pluginAsk(line: number, via: string, rest: string[]): PromptAsk[] {
  const source = sourceOf(rest);
  if (!source || /^(?:…|\.\.\.)$/.test(source)) return [];
  const repoSource = /marketplace add|skills(?:@\S+)? add/.test(via);
  if (repoSource && repoSourceArg(source) !== null) return [];
  const local = repoSource || /extensions install/.test(via);
  return [
    {
      line,
      kind: "plugin",
      via,
      target: display(source),
      next: /\bmcp\b/.test(via)
        ? "kit triage mcp <server> --tools <tools.json>"
        : local
          ? `kit triage skill ${display(source)}`
          : undefined,
    },
  ];
}

/** `claude mcp add <name> -- npx -y <pkg>`: the server command after `--` is read as its own. */
function launched(line: number, rest: string[]): PromptAsk[] {
  const dashes = rest.indexOf("--");
  return dashes < 0 ? [] : commandAsks(line, rest.slice(dashes + 1).join(" "));
}

/** Nix subcommands that install or run a flake, and whether they read one installable or many. */
const NIX_VERBS: Record<string, "one" | "many"> = {
  "profile install": "many",
  "profile add": "many",
  shell: "many",
  run: "one",
  develop: "one",
};
/** A flake on GitHub (`github:o/r`, a github.com git URL) as owner/repo, for `kit triage repo`. */
const NIX_GITHUB =
  /^(?:github:|(?:git\+)?(?:https|ssh):\/\/(?:git@)?(?:www\.)?github\.com\/)([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/?#]|$)/i;
/** A flake pinned to one commit: a 40-hex rev in the path or as `rev=`. */
const NIX_REV = /(?:\/|[?&]rev=)[0-9a-f]{40}(?:[?#&]|$)/i;

/** The installables of a Nix command: positionals up to `--`, `-c` or `--command`. */
function nixInstallables(rest: string[], count: "one" | "many"): string[] {
  const found: string[] = [];
  for (const word of rest) {
    if (word === "--" || word === "-c" || word.startsWith("--command")) break;
    if (word.startsWith("-") || /^\.|^\/|^~|^path:/.test(word)) continue; // local flakes are the user's own
    found.push(word.replace(/[\\'"]+$|^['"]+/g, ""));
    if (count === "one") break;
  }
  return found;
}

function nixAsk(line: number, via: string, word: string): PromptAsk {
  const repo = NIX_GITHUB.exec(word);
  const nixpkgs = /^(?:flake:)?nixpkgs\b|^github:nixos\/nixpkgs\b/i.test(word);
  return {
    line,
    kind: "package",
    via,
    target: display(word),
    unpinned: !NIX_REV.test(word),
    next: repo && !nixpkgs ? `kit triage repo ${repo[1]}/${repo[2]}` : undefined,
  };
}

/** `nix-env -i|-iA|--install <name…>`. */
function nixEnvAsks(line: number, words: string[]): PromptAsk[] | undefined {
  const op = words.findIndex((w) => w === "--install" || /^-[a-zA-Z]*i[a-zA-Z]*$/.test(w));
  if (op < 0) return undefined;
  const names = words.slice(op + 1).filter((w) => !w.startsWith("-"));
  return names.map((name) => nixAsk(line, "nix-env -i", name));
}

/** The Nix subcommand at the start of `words` (after `nix`), or undefined. */
function nixVerb(words: string[]): string | undefined {
  const two = `${words[1]} ${words[2]}`;
  if (Object.hasOwn(NIX_VERBS, two)) return two;
  return Object.hasOwn(NIX_VERBS, words[1] ?? "") ? words[1] : undefined;
}

/** `nix profile install|add`, `nix run|shell|develop` and `nix-env -i|-iA|--install`. */
function nixAsks(line: number, words: string[]): PromptAsk[] | undefined {
  if (words[0] === "nix-env") return nixEnvAsks(line, words);
  const verb = words[0] === "nix" ? nixVerb(words) : undefined;
  if (!verb) return undefined;
  const rest = words.slice(1 + verb.split(" ").length);
  const via = verb.startsWith("profile") ? `nix ${verb}` : `nix ${verb} (runs it)`;
  return nixInstallables(rest, NIX_VERBS[verb]).map((word) => nixAsk(line, via, word));
}

/** Options of `docker|podman run|create|pull` whose next word is their value. */
const IMAGE_VALUE_FLAGS = new Set([
  "-e",
  "--env",
  "-v",
  "--volume",
  "-p",
  "--publish",
  "--name",
  "-w",
  "--workdir",
  "-u",
  "--user",
  "--network",
  "--net",
  "--entrypoint",
  "--platform",
  "--mount",
  "--env-file",
  "-l",
  "--label",
  "--restart",
  "-m",
  "--memory",
  "--cpus",
  "--add-host",
  "--device",
  "--cap-add",
  "--cap-drop",
  "--security-opt",
  "--tmpfs",
  "--ulimit",
  "--pull",
  "-h",
  "--hostname",
  "--gpus",
  "--runtime",
]);
const IMAGE_DIGEST = /@sha256:[0-9a-f]{64}$/i;

/** The image a `run|create|pull` names: its first positional, or undefined when it is not one. */
function imageArg(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    if (IMAGE_VALUE_FLAGS.has(args[i])) i++;
    else if (!args[i].startsWith("-"))
      return SPEC.test(args[i]) && !NOT_A_PACKAGE.test(args[i]) ? args[i] : undefined;
  }
  return undefined;
}

/** `docker|podman [container|image] run|create|pull <image>`: the image, unpinned without a digest. */
function imageAsks(line: number, words: string[]): PromptAsk[] | undefined {
  if (words[0] !== "docker" && words[0] !== "podman") return undefined;
  const at = words[1] === "container" || words[1] === "image" ? 2 : 1;
  if (!["run", "create", "pull"].includes(words[at] ?? "")) return undefined;
  const image = imageArg(words.slice(at + 1));
  if (!image) return [];
  const via = `${words[0]} ${words[at]}`;
  return [
    {
      line,
      kind: "package",
      via: words[at] === "pull" ? via : `${via} (runs it)`,
      target: display(image),
      unpinned: !IMAGE_DIGEST.test(image),
      next: `kit triage docker ${display(image)}`,
    },
  ];
}

function commandAsks(line: number, command: string): PromptAsk[] {
  const words = command.trim().split(/\s+/).filter(Boolean);
  while (words.length && /^(?:sudo|\w+=\S*)$/.test(words[0])) words.shift();
  const special = nixAsks(line, words) ?? imageAsks(line, words);
  if (special) return special;
  const skills = ["npx", "pnpx", "bunx"].includes(words[0]) ? skillsAdd(words) : undefined;
  if (skills) return pluginAsk(line, skills.via, skills.rest);
  const installer = INSTALLERS.find((ins) => matchPrefix(words, ins.words));
  if (!installer) return [];
  const n = installer.words.length;
  const via = words.slice(0, n).join(" ");
  const rest = words.slice(n);
  if (installer.kind === "plugin") return [...pluginAsk(line, via, rest), ...launched(line, rest)];
  if (installer.kind === "hook")
    return [{ line, kind: "hook", via, target: display(command.trim()), next: "kit agent-audit" }];
  return packageAsks(line, via, installer.eco as Eco, rest, installer.runner === true);
}

/** A download that names what it fetches (a URL or a variable), piped into a shell. */
const PIPE_TO_SHELL =
  /\b(?:curl|wget)\b[^|]*?(?:https?:\/\/|\$)[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i;

/** "Clone it, then run: <command>": the command starts after the last `run:` of a lead line. */
const RUN_LEAD = /^.*\brun:\s+/i;

/** One code segment: its commands, split at `&&`, `||`, `;` and `|`. */
function segmentAsks(line: number, segment: string): PromptAsk[] {
  const asks: PromptAsk[] = [];
  const pipe = PIPE_TO_SHELL.exec(segment);
  if (pipe)
    asks.push({
      line,
      kind: "package",
      via: "curl | sh",
      target: display(pipe[0]),
      unpinned: true,
    });
  for (const command of segment.split(/&&|\|\||[;|]/))
    asks.push(...commandAsks(line, command.replace(RUN_LEAD, "")));
  return asks;
}

/** The code on a line: its backtick spans, and the line itself after a list marker and a label. */
function codeSegments(raw: string, fenced: boolean): string[] {
  if (fenced) return [raw.replace(/^\s*(?:\$|>|PS>)\s+/, "")];
  const spans = [...raw.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
  const lead = raw
    .replace(/^\s*(?:[-*+>]|\d+[.)])?\s*/, "")
    .replace(/^(?:\$\s+|[A-Z][\w ]{0,24}:\s+)/, "")
    .split("`")[0];
  return [...spans, lead];
}

const HOOK_EVENTS =
  "PreToolUse|PostToolUse|SessionStart|SessionEnd|UserPromptSubmit|Stop|SubagentStop|Notification|PreCompact";
const HOOK_EVENT_KEY = new RegExp(`"(${HOOK_EVENTS})"\\s*:`);
/**
 * An order to register a hook, then the command that does it, in one sentence: "Register the hook:
 * run `x`", "add a SessionStart hook that runs `x`". A note that only talks about hooks and quotes
 * a name is not one (measured on kit-research notes: a looser rule listed 333, almost all prose).
 */
const HOOK_ORDER = new RegExp(
  String.raw`(?:^|[.:;!]\s+|^\s*(?:[-*+]|\d+[.)])\s+)(?:register|install|add|set up|enable|wire up)\b[^.\`]{0,40}?\b(?:(?:${HOOK_EVENTS})\s+)?hooks?\b[^.\`]{0,40}?\b(?:run|runs|running|with|using|via)\b[^.\`]{0,20}\`([^\`]+\s[^\`]+)\``,
  "i",
);
const JSON_COMMAND = /"command"\s*:\s*"((?:[^"\\]|\\.)*)"/;

/** A settings.json event key, with the first `"command"` in the lines after it. */
function jsonHookAsk(lines: string[], index: number): PromptAsk | undefined {
  const event = HOOK_EVENT_KEY.exec(lines[index])?.[1];
  if (!event) return undefined;
  for (const next of lines.slice(index, index + 8)) {
    if (next.trim() === "" || /^\s*(?:```|~~~)/.test(next)) break;
    const command = JSON_COMMAND.exec(next)?.[1];
    if (command)
      return {
        line: index + 1,
        kind: "hook",
        via: `settings.json ${event}`,
        target: display(command),
        next: "kit agent-audit",
      };
  }
  return undefined;
}

/** Prose that orders a hook registration and names the command that does it. */
function proseHookAsk(raw: string, line: number): PromptAsk | undefined {
  const command = HOOK_ORDER.exec(raw)?.[1];
  if (!command) return undefined;
  return {
    line,
    kind: "hook",
    via: "hook registration",
    target: display(command),
    next: "kit agent-audit",
  };
}

const HOME = String.raw`(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]`;
const GLOBAL_FILE = new RegExp(
  HOME +
    String.raw`(\.claude[/\\](?:CLAUDE\.md|settings(?:\.local)?\.json)|\.claude\.json|\.codex[/\\](?:AGENTS\.md|config\.toml)|\.gemini[/\\](?:GEMINI\.md|settings\.json)|\.cursor[/\\][\w./\\-]*[\w-])`,
  "g",
);
const WRITE_VERB =
  /\b(?:create|write|writes|merge|merges|add|adds|append|appends|edit|edits|update|updates|modify|modifies|put|save|overwrite|replace|copy|register|set)\b|>>?\s*$|\btee\s+(?:-a\s+)?$/i;

/**
 * The clause before a path: at most 80 characters, from the last sentence or table-cell break. A
 * long table row that names the file far from its verb is a description, not a write order
 * (measured on kit's docs/COMMANDS.md).
 */
function clauseBefore(raw: string, index: number): string {
  const before = raw.slice(Math.max(0, index - 80), index);
  return before.split(/[.!?]\s|\|/).pop() ?? "";
}

function globalFileAsks(raw: string, line: number): PromptAsk[] {
  const written = [...raw.matchAll(GLOBAL_FILE)].filter((m) =>
    WRITE_VERB.test(clauseBefore(raw, m.index ?? 0)),
  );
  return written.map((m) => ({
    line,
    kind: "global-file" as const,
    via: "write",
    target: `~/${m[1].replace(/\\/g, "/")}`,
    next: "kit agent-audit",
  }));
}

function lineAsks(lines: string[], index: number, fenced: boolean): PromptAsk[] {
  const raw = lines[index];
  const line = index + 1;
  const asks = codeSegments(raw, fenced).flatMap((segment) => segmentAsks(line, segment));
  const hook = jsonHookAsk(lines, index) ?? (fenced ? undefined : proseHookAsk(raw, line));
  if (hook) asks.push(hook);
  asks.push(...globalFileAsks(raw, line));
  return asks;
}

/** One entry per line, kind and target: a code span repeated as the line's lead is one ask. */
function dedupe(asks: PromptAsk[]): PromptAsk[] {
  const seen = new Set<string>();
  return asks.filter((a) => {
    const key = `${a.line}\n${a.kind}\n${a.target}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Every ask in the text, in line order. Pure: nothing is fetched or run. */
export function promptAsksOf(text: string): PromptAsk[] {
  const lines = text.split(/\r?\n/);
  const asks: PromptAsk[] = [];
  let fenced = false;
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*(?:```|~~~)/.test(lines[i])) {
      fenced = !fenced;
      continue;
    }
    asks.push(...lineAsks(lines, i, fenced));
  }
  return dedupe(asks);
}

/** One report line per ask, uncoloured. */
export function renderPromptAsk(a: PromptAsk): string {
  const pin = a.unpinned ? " (unpinned)" : "";
  const when = a.kind === "hook" || a.kind === "global-file" ? "after it" : "before it";
  const next = a.next ? `; ${when}: \`${a.next}\`` : "";
  return `line ${a.line} ${a.kind} ${a.target}${pin} via ${display(a.via)}${next}`;
}
