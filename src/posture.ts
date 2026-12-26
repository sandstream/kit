/**
 * `kit posture`: what this repository forbids today, as one read-only, deterministic list.
 *
 * kit-research `reporecon-vs-kit`: a person signing off risk or compliance asked "what will this
 * setup never do?" and had to read `.kit.toml`, the signed profile, three harnesses' hook files and
 * the protected-path list to answer. This module collects those answers. Each item says what is
 * forbidden, where the rule comes from (`source`), the file that holds it, and whether it is in
 * force now (a gate that a harness does not run, or a profile scope whose signature does not
 * verify, is listed but marked not in force, with the reason).
 *
 * Sources, each read with the reader `kit check` uses:
 * - `.kit.toml`: `[policy]`, `[air_gap]`, `[supply_chain]` and `[governance]` (`loadConfig`).
 * - The signed profile's `[scope]`: egress, secrets, filesystem, keyless hosts (`loadProfile`,
 *   `verifyProfileSignature`). kit enforces a scope only when its signature verifies.
 * - Installed gates per harness: Claude Code (`gateLiveness` + `withUserGates`, the
 *   `enforcement gate liveness` row), Codex (`codexGateStatus`, the Codex hook trust row) and
 *   GitHub Copilot CLI (`copilotGateLivenessNote`).
 * - Protected paths: `.github/kit-protected-paths.json` (`parseProtectedPathRules`).
 * - The user config homes: `$CLAUDE_CONFIG_DIR` and `$CODEX_HOME` when set, where the harness reads
 *   its user-level gates instead of `~/.claude` and `~/.codex` (src/posture-config-home.ts).
 *
 * Read-only: it reads files and runs nothing, uses no model and no network. Deterministic: the
 * same files give the same JSON, with no timestamp and no absolute path in it.
 */
import { claudeMcpGateWired } from "./agent-config-mcp-gate.js";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { COPILOT_HOOK_FILE, copilotGateLivenessNote } from "./agent-gate-copilot.js";
import { gateLiveness } from "./agent-config.js";
import { codexGateStatus } from "./codex-hook-trust.js";
import { loadConfig } from "./config.js";
import { userGateCommands, userSettingsShown, withUserGates } from "./gate-liveness-user.js";
import { loadProfile } from "./profile/schema.js";
import { verifyProfileSignature } from "./profile/sign.js";
import { parseProtectedPathRules } from "./review-protected-paths.js";
import { configHomes, strandedUserGates, type PostureConfigHome } from "./posture-config-home.js";

export interface PostureItem {
  /** Stable id, e.g. `config.policy.untriaged_scripts`. Items are sorted by it. */
  id: string;
  /** What is forbidden or required, in one sentence. */
  forbids: string;
  /** `kit.toml`, `profile.scope`, `gate:<harness>` or `protected-paths`. */
  source: string;
  /** The file that holds the rule, `/`-separated; `~/` for one under the home directory. */
  file: string;
  /** The key or entry in that file, when there is one. */
  key?: string;
  /** False when the rule is written down but kit does not apply it now; `reason` says why. */
  in_force: boolean;
  reason?: string;
  /** The values the rule lists (hosts, paths, operations), when it lists any. */
  values?: string[];
}

export interface PostureReport {
  schema: "kit-posture/1";
  sources: {
    kit_toml: "present" | "absent" | "invalid";
    profile: "absent" | "valid" | "invalid" | "unsigned" | "unverifiable" | "revoked";
    protected_paths: "present" | "absent" | "invalid";
  };
  items: PostureItem[];
  /** Harness config homes a variable moved away from the default; absent when none is. */
  config_homes?: PostureConfigHome[];
}

const KIT_TOML = ".kit.toml";
const PROFILE = ".kit-profile.toml";
const PROTECTED = ".github/kit-protected-paths.json";

type Config = Awaited<ReturnType<typeof loadConfig>>;

function configItem(
  id: string,
  forbids: string,
  key: string,
  extra: Partial<PostureItem> = {},
): PostureItem {
  return {
    id: `config.${id}`,
    forbids,
    source: "kit.toml",
    file: KIT_TOML,
    key,
    in_force: true,
    ...extra,
  };
}

/** Rules that are one key with one value in `.kit.toml`: [key, is it set, what it forbids]. */
const SWITCHES: [string, (c: Config) => boolean, string][] = [
  [
    "policy.default_mode",
    (c) => c.policy?.default_mode === "read-only",
    "kit refuses its own write commands: the repository is read-only.",
  ],
  [
    "policy.untriaged_scripts",
    (c) => c.policy?.untriaged_scripts === "deny",
    "An install that runs lifecycle scripts kit has not triaged is refused.",
  ],
  [
    "air_gap.enabled",
    (c) => c.air_gap?.enabled === true,
    "kit makes no request to a public registry, advisory feed or API; it uses the configured mirrors only.",
  ],
  [
    "governance.approval.production_writes",
    (c) => c.governance?.approval?.production_writes === true,
    "A production write does not run without a person's approval.",
  ],
  [
    "governance.approval.secret_rotations",
    (c) => c.governance?.approval?.secret_rotations === true,
    "A secret rotation does not run without a person's approval.",
  ],
];

function refusedCommandItems(config: Config): PostureItem[] {
  return (config.policy?.refuse_commands ?? []).map((rule) =>
    configItem(
      `policy.refuse_commands.${rule.command}`,
      `An agent does not run \`${rule.command}\`.`,
      "policy.refuse_commands",
    ),
  );
}

function adminHostItems(config: Config): PostureItem[] {
  return (config.policy?.admin_hosts ?? []).map((host) =>
    configItem(
      `policy.admin_hosts.${host}`,
      `A write to ${host} from an agent's shell command does not run without a person's approval.`,
      "policy.admin_hosts",
    ),
  );
}

function agentWriteItems(config: Config): PostureItem[] {
  const writes = Object.entries(config.policy?.agent_writes ?? {});
  return writes
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([vendor, ops]) =>
      configItem(
        `policy.agent_writes.${vendor}`,
        ops.length === 0
          ? `Every agent write to ${vendor} is refused.`
          : `An agent write to ${vendor} other than the listed operations is refused.`,
        `policy.agent_writes.${vendor}`,
        { values: [...ops].sort() },
      ),
    );
}

/** The `[supply_chain]` cooling period, kit's 14-day default included; none when it is 0. */
function coolingItems(config: Config): PostureItem[] {
  const set = config.supply_chain?.min_release_age_days;
  const days = set ?? 14;
  if (days <= 0) return [];
  const hold = config.supply_chain?.min_release_age_enforce !== false;
  const effect = hold ? "holds back the triage pass" : "is warned about, not held";
  const key = "supply_chain.min_release_age_days";
  const extra = set === undefined ? { reason: "kit default (14 days); not set in .kit.toml" } : {};
  return [
    configItem(key, `A dependency release younger than ${days} day(s) ${effect}.`, key, extra),
  ];
}

/** `[governance]` applies only when it is enabled; its rules are listed either way. */
function governanceOff(config: Config): Partial<PostureItem> {
  return config.governance?.enabled === true
    ? {}
    : { in_force: false, reason: "[governance] enabled is not true" };
}

function accessItems(config: Config): PostureItem[] {
  const off = governanceOff(config);
  return (["dev", "staging", "prod"] as const).flatMap((env) => {
    const access = config.governance?.access?.[env];
    const denied = (["read", "write", "delete"] as const).filter((op) => access?.[op] === false);
    if (denied.length === 0) return [];
    const key = `governance.access.${env}`;
    const forbids = `Agent operations of these kinds on ${env} are refused.`;
    return [configItem(key, forbids, key, { values: denied, ...off })];
  });
}

const LIMITS = [
  "max_tokens_per_day",
  "max_operations_per_hour",
  "max_session_minutes",
  "max_tool_calls_per_session",
  "max_child_agents",
  "max_child_agents_per_hour",
  "max_repeated_calls",
  "max_consecutive_denies",
] as const;

function limitItems(config: Config): PostureItem[] {
  const off = governanceOff(config);
  const ops = config.governance?.approval?.destructive_operations ?? [];
  const approval = "governance.approval.destructive_operations";
  const items =
    ops.length === 0
      ? []
      : [
          configItem(
            approval,
            "These operations do not run without a person's approval.",
            approval,
            { values: [...ops].sort(), ...off },
          ),
        ];
  for (const key of LIMITS) {
    const value = config.governance?.agent?.[key];
    if (typeof value !== "number") continue;
    const forbids = `An agent past its limit ${key} = ${value} is refused further operations.`;
    items.push(configItem(`governance.agent.${key}`, forbids, `governance.agent.${key}`, off));
  }
  return items;
}

function configRules(config: Config): PostureItem[] {
  const switches = SWITCHES.filter(([, on]) => on(config)).map(([key, , forbids]) =>
    configItem(key, forbids, key, key.startsWith("governance.") ? governanceOff(config) : {}),
  );
  return [
    ...switches,
    ...agentWriteItems(config),
    ...refusedCommandItems(config),
    ...adminHostItems(config),
    ...coolingItems(config),
    ...accessItems(config),
    ...limitItems(config),
  ];
}

async function configItems(
  root: string,
): Promise<{ status: PostureReport["sources"]["kit_toml"]; items: PostureItem[] }> {
  if (!existsSync(join(root, KIT_TOML))) return { status: "absent", items: [] };
  try {
    const config = await loadConfig(join(root, KIT_TOML));
    return { status: "present", items: configRules(config) };
  } catch {
    return { status: "invalid", items: [] };
  }
}

const SCOPE_RULES = [
  ["egress", "The agent reaches no host outside this list."],
  ["secrets", "An operation sees no secret outside these names."],
  ["fs", "Writes stay inside these paths."],
  ["sign", "These hosts take a signed request, never a stored token."],
] as const;

async function profileItems(
  root: string,
): Promise<{ status: PostureReport["sources"]["profile"]; items: PostureItem[] }> {
  if (!existsSync(join(root, PROFILE))) return { status: "absent", items: [] };
  let profile;
  try {
    profile = await loadProfile(root);
  } catch {
    return { status: "invalid", items: [] };
  }
  const verdict = await verifyProfileSignature(root);
  const valid = verdict.status === "valid";
  const items: PostureItem[] = [];
  for (const [key, forbids] of SCOPE_RULES) {
    const values = profile?.scope?.[key];
    if (!values) continue;
    items.push({
      id: `profile.scope.${key}`,
      forbids,
      source: "profile.scope",
      file: PROFILE,
      key: `scope.${key}`,
      in_force: valid,
      ...(valid
        ? {}
        : {
            reason: `signature ${verdict.status}: kit enforces a scope only when its signature verifies`,
          }),
      values: [...values].sort(),
    });
  }
  return { status: profile ? verdict.status : "absent", items };
}

/** What each kit gate refuses, in one sentence. */
const GATE_FORBIDS: Record<string, string> = {
  "gate-bash":
    "Untriaged package installs, forge merges and the other shell commands kit's install gate refuses are blocked before they run.",
  "gate-env": "Plaintext secret writes to .env files are blocked before they run.",
  "gate-mcp":
    "MCP tool calls that carry a private key or a provider token, or that merge or approve a pull request, are blocked before they run.",
  "gate-egress": "Network egress outside the signed profile scope is blocked before it runs.",
};

/** Gates left in `~/.claude/settings.json` that Claude Code does not read (src/posture-config-home.ts). */
function strandedItems(
  home: string,
  env: Record<string, unknown>,
  wired: (gate: string) => boolean,
): PostureItem[] {
  return strandedUserGates(home, env, wired).map((gate) => ({
    id: `gate.claude-code.${gate}`,
    forbids: GATE_FORBIDS[gate]!,
    source: "gate:claude-code",
    file: "~/.claude/settings.json",
    key: `hooks.PreToolUse ${gate}`,
    in_force: false,
    reason:
      "CLAUDE_CONFIG_DIR is set, so Claude Code reads its user settings from $CLAUDE_CONFIG_DIR/settings.json, not from ~/.claude/settings.json",
  }));
}

/** The installed gates of each harness kit reads, and whether that harness runs them. */
export function gateItems(root: string, home: string, env: Record<string, unknown>): PostureItem[] {
  const items: PostureItem[] = [];
  const live = withUserGates(gateLiveness(root), home, env);
  const user = userGateCommands(home, env).length > 0;
  const problem =
    live.problems.length > 0
      ? { in_force: false, reason: `gate command cannot start: ${live.problems.join("; ")}` }
      : {};
  const claude: [string, boolean][] = [
    ["gate-bash", live.installGate],
    ["gate-env", live.envGate],
    ["gate-mcp", claudeMcpGateWired(root, home, env)],
    ["gate-egress", live.egressGate],
  ];
  const wiredGate = (g: string) => claude.some(([gate, wired]) => gate === g && wired);
  items.push(...strandedItems(home, env, wiredGate));
  for (const [gate, wired] of claude) {
    if (!wired) continue;
    items.push({
      id: `gate.claude-code.${gate}`,
      forbids: GATE_FORBIDS[gate]!,
      source: "gate:claude-code",
      file: user
        ? `.claude/settings.json, ${userSettingsShown(home, env)}`
        : ".claude/settings.json",
      key: `hooks.PreToolUse ${gate}`,
      in_force: true,
      ...problem,
    });
  }
  const codex = codexGateStatus(root, home, env);
  for (const gate of [...new Set(codex?.hooks.map((h) => h.gate) ?? [])].sort()) {
    const trusted =
      codex!.projectTrusted && codex!.hooks.some((h) => h.gate === gate && h.trust === "trusted");
    items.push({
      id: `gate.codex.${gate}`,
      forbids: GATE_FORBIDS[gate]!,
      source: "gate:codex",
      file: ".codex/config.toml",
      key: `hooks.PreToolUse ${gate}`,
      in_force: trusted,
      ...(trusted
        ? {}
        : {
            reason:
              "Codex has not trusted this project or this hook, so it does not run it (kit check: codex hook trust)",
          }),
    });
  }
  const copilot = copilotGateLivenessNote(root);
  if (copilot)
    items.push({
      id: "gate.copilot.gate-bash",
      forbids: GATE_FORBIDS["gate-bash"]!,
      source: "gate:copilot",
      file: COPILOT_HOOK_FILE.split("\\").join("/"),
      key: "hooks.preToolUse gate-bash",
      in_force: true,
      reason: copilot,
    });
  return items;
}

function protectedItems(root: string): {
  status: PostureReport["sources"]["protected_paths"];
  items: PostureItem[];
} {
  let rules: Record<string, { exact: string[]; prefix: string[] }>;
  try {
    rules = parseProtectedPathRules(
      readFileSync(join(root, ".github", "kit-protected-paths.json"), "utf8"),
    );
  } catch (e) {
    const missing = (e as NodeJS.ErrnoException).code === "ENOENT";
    return { status: missing ? "absent" : "invalid", items: [] };
  }
  const items = Object.keys(rules)
    .filter((cls) => rules[cls]!.exact.length + rules[cls]!.prefix.length > 0)
    .sort()
    .map((cls): PostureItem => ({
      id: `protected-paths.${cls}`,
      forbids: `An agent does not merge a change to these ${cls} paths; a person does.`,
      source: "protected-paths",
      file: PROTECTED,
      key: cls,
      in_force: true,
      values: [...rules[cls]!.exact, ...rules[cls]!.prefix.map((p) => `${p}*`)].sort(),
    }));
  return { status: "present", items };
}

/** The posture of `root`. `home` and `env` are where the harness user configs are read. */
export async function readPosture(
  root: string,
  home: string = homedir(),
  env: Record<string, unknown> = process.env,
): Promise<PostureReport> {
  const config = await configItems(root);
  const profile = await profileItems(root);
  const gates = gateItems(root, home, env);
  const prot = protectedItems(root);
  const items = [...config.items, ...profile.items, ...gates, ...prot.items].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0,
  );
  const homes = configHomes(home, env);
  return {
    schema: "kit-posture/1",
    sources: { kit_toml: config.status, profile: profile.status, protected_paths: prot.status },
    items,
    ...(homes.length > 0 && { config_homes: homes }),
  };
}
