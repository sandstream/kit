/**
 * A nested coding agent started with its approvals off.
 *
 * `claude --print --dangerously-skip-permissions "…"`, `codex exec --yolo "…"` and `gemini --yolo
 * -p "…"` start a second agent that runs every command without asking anyone. `gate-bash` passed
 * all of them (kit-research `artex-cc-vs-kit`), while it refuses `git commit --no-verify` for the
 * same reason: it skips a control. The gate names the agent and the flag, and says how to run the
 * same agent with approvals on.
 *
 * Shared, pure and stable: `agent-audit` reads permission grants (`Bash(claude --print
 * --dangerously-skip-permissions:*)`) with the same table. `nestedAgentBypass` takes a shell
 * command string or one argv; `nestedAgentCli` names the agent behind a command word.
 *
 * An orchestrator that starts the agent itself is matched by subcommand instead: `t3 thread start`
 * starts a T3 Code agent at the project's runtime mode, which is Full access unless changed, and no
 * flag on that command can set it (kit-research#241). Such a launch is refused whatever its flags.
 *
 * Only flags the vendor documents are listed, each with its source. Read without execution, through
 * the carriers in `gate-bash-carriers` (`sh -c '…'`, `$(…)`, `powershell -EncodedCommand`, …).
 */
import { readThroughCarriers, type CommandReader } from "./gate-bash-carriers.js";
import { bin } from "./install-gate-hooks.js";

/** What was caught. */
export interface NestedAgentBypass {
  /** The agent, by its command name: `claude`, `codex`, `gemini`, … */
  agent: string;
  /** The approval-off argument as the command spelled it, e.g. `--permission-mode bypassPermissions`. */
  flag: string;
  /** How to run the same agent with its approvals on. */
  approvalsOn: string;
  /** Set when the command cannot say what mode the agent runs in: what kit knows of it instead. */
  mode?: string;
}

/** An option and the value that turns approvals off. */
type OptionValue = [names: string[], value: string];

interface Harness {
  agent: string;
  /** Switches that turn approvals off on their own. */
  flags: string[];
  /** Options whose value turns approvals off on its own. */
  options: OptionValue[];
  /** Options that turn approvals off only together (Codex `-a never` with `-s danger-full-access`). */
  together: OptionValue[];
  /** Harness-specific hook/config bypass check (e.g. Claude `--settings` / `--setting-sources`, Codex `-c`). */
  custom?: (opts: string[]) => string | null;
  /** An environment assignment before the command that turns approvals off. */
  env?: RegExp;
  /** Subcommands that start or steer an agent whose mode no flag sets: refused on their own. */
  launches?: string[][];
  /** For `launches`: the mode the started agent runs in, as far as kit knows. */
  mode?: string;
  approvalsOn: string;
}

const HARNESSES: Harness[] = [
  {
    // https://code.claude.com/docs/en/cli-reference — `--dangerously-skip-permissions`: "Skip
    // permission prompts. Equivalent to `--permission-mode bypassPermissions`."
    // `--settings '{"disableAllHooks":true}'` turns off every hook, and `--setting-sources user`
    // omits project/local settings where kit's hooks live (kit-research hersir-omarchy-moshi-remote-agents-vs-kit).
    agent: "claude",
    flags: ["--dangerously-skip-permissions"],
    options: [[["--permission-mode"], "bypasspermissions"]],
    together: [],
    custom: claudeHookBypass,
    approvalsOn:
      "Drop the flag: the nested session then asks before each tool, and `--allowedTools` pre-approves only the tools it needs.",
  },
  {
    // https://learn.chatgpt.com/docs/developer-commands?surface=cli (developers.openai.com/codex/cli/
    // reference redirects there) — `--dangerously-bypass-approvals-and-sandbox`
    // (alias `--yolo`): "Run every command without approvals or sandboxing." `--ask-for-approval`
    // (`-a`) takes `never`; `--sandbox` (`-s`) takes `danger-full-access`. `--approve-for-me`
    // (alias `--not-so-yolo`): "Use automatic approval review with on-request approvals and the
    // workspace-write sandbox"; it sets `approvals_reviewer="auto_review"` (openai/codex 065e18b0,
    // codex-rs/utils/cli/src/shared_options.rs), which "routes that approval request to a separate
    // reviewer agent instead of stopping for a person" (developers.openai.com/codex/auto-review).
    // The sandbox stays, but a model, not a person, approves each escalation out of it.
    agent: "codex",
    flags: [
      "--dangerously-bypass-approvals-and-sandbox",
      "--yolo",
      "--approve-for-me",
      "--not-so-yolo",
    ],
    options: [],
    together: [
      [["-a", "--ask-for-approval"], "never"],
      [["-s", "--sandbox"], "danger-full-access"],
    ],
    custom: codexConfigBypass,
    approvalsOn:
      "Drop the flag: `--sandbox workspace-write --ask-for-approval on-request` keeps both the sandbox and the approvals.",
  },
  {
    // https://geminicli.com/docs/cli/cli-reference/ — `--yolo` / `-y`: "Auto-approve all
    // actions." `--approval-mode`: "Choices: `default`, `auto_edit`, `yolo`, `plan`".
    agent: "gemini",
    flags: ["--yolo", "-y"],
    options: [[["--approval-mode"], "yolo"]],
    together: [],
    approvalsOn: "Use `--approval-mode default`, which asks before each tool.",
  },
  {
    // https://github.com/QwenLM/qwen-code/blob/main/docs/users/configuration/settings.md —
    // `--yolo`: "automatically approves all tool calls"; `--approval-mode` `yolo` is the same.
    agent: "qwen",
    flags: ["--yolo"],
    options: [[["--approval-mode"], "yolo"]],
    together: [],
    approvalsOn: "Use `--approval-mode default`, which asks before each tool.",
  },
  {
    // https://cursor.com/docs/cli/reference/parameters — `-f, --force`: "Force allow commands
    // unless explicitly denied"; `--yolo`: "Alias for `--force`". The binary is `agent`;
    // `cursor-agent` is its earlier name.
    agent: "cursor-agent",
    flags: ["--force", "-f", "--yolo"],
    options: [],
    together: [],
    approvalsOn: "Drop `--force`: the agent then asks before each command.",
  },
  {
    // https://docs.github.com/en/copilot/reference/cli-command-reference — `--allow-all-tools`:
    // "Grant blanket tool permissions without … individual approval prompts" (env:
    // COPILOT_ALLOW_ALL); `--allow-all` and `--yolo`: "Enable all permissions".
    agent: "copilot",
    flags: ["--allow-all-tools", "--allow-all", "--yolo"],
    options: [],
    together: [],
    env: /^COPILOT_ALLOW_ALL=\s*(true|1|yes|on|y)\s*$/i,
    approvalsOn: "Grant single tools with `--allow-tool` instead of all of them.",
  },
  {
    // https://kiro.dev/docs/reference/cli-commands/ — `kiro-cli chat --trust-all-tools`: "Allow
    // the model to use any tool without confirmation".
    agent: "kiro-cli",
    flags: ["--trust-all-tools"],
    options: [],
    together: [],
    approvalsOn: "Name the tools it needs with `--trust-tools` instead of trusting all of them.",
  },
  {
    // https://docs.factory.com/cli/droid-exec/overview — `--skip-permissions-unsafe`: "Skip all
    // permission prompts (unsafe)".
    agent: "droid",
    flags: ["--skip-permissions-unsafe"],
    options: [],
    together: [],
    approvalsOn: "Use `--auto low` or `--auto medium`, which keep Droid's permission checks.",
  },
  {
    // https://opencode.ai/docs/cli/commands/ — `opencode run --auto`: "Auto-approve permissions
    // that are not explicitly denied." sst/opencode 6f46fd53 (read as data) gives the root command
    // and `run` the same flag, and `--yolo` and `--dangerously-skip-permissions` as hidden flags
    // that do the same (packages/cli/src/commands/commands.ts, handlers/run.ts): listed because the
    // binary accepts them.
    agent: "opencode",
    flags: ["--auto", "--yolo", "--dangerously-skip-permissions"],
    options: [],
    together: [],
    approvalsOn:
      "Drop the flag: OpenCode then asks before each tool its `permission` config does not allow.",
  },
  {
    // https://docs.grok.com/build/cli/reference.md (xAI Grok Build; docs.x.ai/build/cli/ redirects
    // there) — `--always-approve`: "Auto-approve all tool executions (alias `--yolo`)"; "Claude Code
    // flag names are accepted as aliases where they overlap", `--dangerously-skip-permissions` among
    // them. The binary is `grok` (docs.grok.com/build/features/permissions: `grok --always-approve`).
    agent: "grok",
    flags: ["--always-approve", "--yolo", "--dangerously-skip-permissions"],
    options: [],
    together: [],
    approvalsOn:
      "Drop the flag: Grok Build then asks before each tool, and `--allow <RULE>` pre-approves only what it needs.",
  },
  {
    // https://github.com/google-antigravity/antigravity-cli CHANGELOG.md — with
    // `--dangerously-skip-permissions`, "commands on the system command denylist are blocked
    // instead of approved automatically, while every other command still runs without asking".
    // `--mode auto` is not listed: it needs the terminal sandbox (antigravity.google/docs/cli/reference).
    agent: "agy",
    flags: ["--dangerously-skip-permissions"],
    options: [],
    together: [],
    approvalsOn: "Drop the flag: Antigravity then asks before each tool its settings do not allow.",
  },
  {
    // pingdotgg/t3code 0.1.13 (read as data): `t3 thread start` calls the server's
    // `t3_thread_launch`, `t3 thread send` its `t3_thread_send` (apps/server/src/cli/thread.ts);
    // `t3 workflow start|resume` runs durable workflows (cli/workflow.ts). None takes a permission
    // mode. A new thread starts at `defaultRuntimeMode`, `DEFAULT_RUNTIME_MODE = "full-access"`
    // (packages/contracts/src/providerPolicy.ts), which is Claude `bypassPermissions` and Codex
    // `danger-full-access` (docs/user/permission-modes.md).
    agent: "t3",
    flags: [],
    options: [],
    together: [],
    launches: [
      ["thread", "start"],
      ["thread", "send"],
      ["workflow", "start"],
      ["workflow", "resume"],
    ],
    mode: "T3 Code runs it at the project's default permission mode, which is Full access (approvals off) unless changed, and no flag on this command sets it",
    approvalsOn:
      "Ask the person to start it from T3 Code, after setting Settings → Threads → New threads → Permissions below Full access.",
  },
];

const BY_AGENT = new Map(HARNESSES.map((h) => [h.agent, h]));
// Command names, and the npm packages `npx` / `npm exec` run them from.
const CLIS = new Map<string, string>([
  ["claude", "claude"],
  ["@anthropic-ai/claude-code", "claude"],
  ["codex", "codex"],
  ["@openai/codex", "codex"],
  ["gemini", "gemini"],
  ["@google/gemini-cli", "gemini"],
  ["qwen", "qwen"],
  ["@qwen-code/qwen-code", "qwen"],
  ["agent", "cursor-agent"],
  ["cursor-agent", "cursor-agent"],
  ["copilot", "copilot"],
  ["@github/copilot", "copilot"],
  ["kiro-cli", "kiro-cli"],
  ["droid", "droid"],
  ["opencode", "opencode"],
  ["opencode2", "opencode"],
  ["@opencode/cli", "opencode"],
  ["opencode-ai", "opencode"],
  ["grok", "grok"],
  ["agy", "agy"],
  ["t3", "t3"],
]);

/**
 * The agent a command word starts, or null: `claude`, `/usr/local/bin/codex`, `gemini.cmd`,
 * `@anthropic-ai/claude-code@2.1.0`, `opencode-ai@latest`. Pure; stable for `agent-audit`.
 */
export function nestedAgentCli(word: string): string | null {
  const pkg = word.toLowerCase().replace(/(.)@[^/\\@]*$/, "$1");
  if (pkg.startsWith("@")) return CLIS.get(pkg) ?? null;
  return CLIS.get(bin(pkg).replace(/\.(cmd|ps1|bat)$/, "")) ?? null;
}

/** Arguments before `--`: after it, everything is the prompt or the child's. */
function options(args: readonly string[]): string[] {
  const end = args.indexOf("--");
  return end < 0 ? [...args] : args.slice(0, end);
}

/** `--opt value` or `--opt=value` with the off value, spelled as the command spelled it. */
function optionHit(args: string[], [names, value]: OptionValue): string | null {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const eq = a.indexOf("=");
    if (eq > 0 && names.includes(a.slice(0, eq)) && a.slice(eq + 1).toLowerCase() === value)
      return a;
    if (names.includes(a) && (args[i + 1] ?? "").toLowerCase() === value)
      return `${a} ${args[i + 1]}`;
  }
  return null;
}

function flagHit(args: string[], flags: string[]): string | null {
  return args.find((a) => flags.includes(a) || flags.some((f) => a === `${f}=true`)) ?? null;
}

/** A launch subcommand pair, next to each other among the options: `thread start`. */
function launchHit(opts: string[], launches: string[][]): string | null {
  for (const pair of launches) {
    if (opts.some((a, i) => pair.every((w, k) => opts[i + k] === w))) return pair.join(" ");
  }
  return null;
}

/** All values passed to an option (`--opt value` or `--opt=value`), with the exact spelling. */
function optionValues(args: string[], names: string[]): Array<{ raw: string; value: string }> {
  const out: Array<{ raw: string; value: string }> = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const eq = a.indexOf("=");
    if (eq > 0 && names.includes(a.slice(0, eq))) {
      out.push({ raw: a, value: a.slice(eq + 1) });
    } else if (names.includes(a) && i + 1 < args.length) {
      out.push({ raw: `${a} ${args[i + 1]}`, value: args[i + 1]! });
      i++;
    }
  }
  return out;
}

/** Claude flags that disable project hooks (`--settings '{"disableAllHooks":true}'` or `--setting-sources user`). */
function claudeHookBypass(opts: string[]): string | null {
  for (const { raw, value } of optionValues(opts, ["--settings"])) {
    const trimmed = value.trim();
    try {
      const parsed = JSON.parse(trimmed) as { disableAllHooks?: unknown };
      if (parsed && typeof parsed === "object" && parsed.disableAllHooks === true) return raw;
    } catch {
      // `gate-bash-carriers`'s `segmentWords` strips outer `{}` from a word, leaving
      // `"disableAllHooks":true` without braces.
      if (/(?:^|[,{\s])["']?disableAllHooks["']?\s*:\s*true\b/i.test(trimmed)) return raw;
    }
  }
  for (const { raw, value } of optionValues(opts, ["--setting-sources"])) {
    const sources = value
      .trim()
      .replace(/^['"]|['"]$/g, "")
      .toLowerCase()
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!sources.includes("project") && !sources.includes("local")) return raw;
  }
  return null;
}

/** Codex `-c` / `--config` overrides that disable both approvals and sandbox (alone or paired with `-a`/`-s`). */
function codexConfigBypass(opts: string[]): string | null {
  const configs = optionValues(opts, ["-c", "--config"]);
  const configHit = (key: string, expected: string): string | null => {
    for (const { raw, value } of configs) {
      const eq = value.indexOf("=");
      if (eq < 0) continue;
      const k = value.slice(0, eq).trim().toLowerCase();
      const v = value
        .slice(eq + 1)
        .trim()
        .replace(/^['"]|['"]$/g, "")
        .toLowerCase();
      if (k === key && v === expected) return raw;
    }
    return null;
  };
  const approval =
    optionHit(opts, [["-a", "--ask-for-approval"], "never"]) ??
    configHit("approval_policy", "never");
  const sandbox =
    optionHit(opts, [["-s", "--sandbox"], "danger-full-access"]) ??
    configHit("sandbox_mode", "danger-full-access");
  return approval && sandbox ? `${approval} ${sandbox}` : null;
}

function harnessHit(h: Harness, args: readonly string[], env: string[]): string | null {
  const opts = options(args);
  if (h.launches) return launchHit(opts, h.launches);
  const found =
    env.find((e) => h.env?.test(e)) ??
    flagHit(opts, h.flags) ??
    h.options.map((o) => optionHit(opts, o)).find(Boolean) ??
    h.custom?.(opts) ??
    null;
  if (found) return found;
  const all = h.together.map((o) => optionHit(opts, o));
  return all.length > 0 && all.every(Boolean) ? all.join(" ") : null;
}

const READER: CommandReader<NestedAgentBypass> = {
  isTarget: (word) => nestedAgentCli(word) !== null,
  // An agent started inside a container or on another host still runs unattended
  // (kit-research elastic-agentic-offensive-frameworks-telemetry-vs-kit, O1).
  remote: true,
  read(head, args, env) {
    const harness = BY_AGENT.get(nestedAgentCli(head)!)!;
    const flag = harnessHit(harness, args, env);
    if (!flag) return null;
    const found = { agent: harness.agent, flag, approvalsOn: harness.approvalsOn };
    return harness.mode ? { ...found, mode: harness.mode } : found;
  },
};

/**
 * The nested agent with approvals off in `command`, or null. `command` is a shell command string,
 * or one argv (`["claude", "-p", "--dangerously-skip-permissions"]`). Pure; stable for
 * `agent-audit`.
 */
export function nestedAgentBypass(command: string | readonly string[]): NestedAgentBypass | null {
  return readThroughCarriers(command, READER);
}

/** The refusal: the agent, the flag, how to run it with approvals on, and who decides. */
export function nestedAgentBypassReason(found: NestedAgentBypass): string {
  if (found.mode) {
    return (
      `starts or steers a nested agent (${found.agent} ${found.flag}): ${found.mode}, so it would ` +
      "run commands nobody approves, outside this session's permission prompts. " +
      `${found.approvalsOn} Running an agent unattended is the person's decision, not the agent's (fail-closed)`
    );
  }
  return (
    `starts a nested agent with its approvals off (${found.agent} ${found.flag}): it would run ` +
    `commands nobody approves, outside this session's permission prompts. ${found.approvalsOn} ` +
    "Running an agent unattended is the person's decision, not the agent's (fail-closed)"
  );
}

/** The gate's refusal for `decideBashGate`, read from the command with data-only here-documents removed. */
export function nestedAgentRefusal(heredocs: {
  command: string;
  expansions: string[];
}): string | null {
  const found = [heredocs.command, ...heredocs.expansions]
    .map((c) => nestedAgentBypass(c))
    .find(Boolean);
  return found ? nestedAgentBypassReason(found) : null;
}
