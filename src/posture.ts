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
 *
 * Read-only: it reads files and runs nothing, uses no model and no network. Deterministic: the
 * same files give the same JSON, with no timestamp and no absolute path in it.
 */
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { COPILOT_HOOK_FILE, copilotGateLivenessNote } from "./agent-gate-copilot.js";
import { gateLiveness } from "./agent-config.js";
import { codexGateStatus } from "./codex-hook-trust.js";
import { loadConfig } from "./config.js";
import { userGateCommands, withUserGates } from "./gate-liveness-user.js";
import { loadProfile } from "./profile/schema.js";
import { verifyProfileSignature } from "./profile/sign.js";
import { parseProtectedPathRules } from "./review-protected-paths.js";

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

function policyItems(config: Config): PostureItem[] {
  const items: PostureItem[] = [];
  const policy = config.policy;
  if (policy?.default_mode === "read-only")
    items.push(
      configItem(
        "policy.default_mode",
        "kit refuses its own write commands: the repository is read-only.",
        "policy.default_mode",
      ),
    );
  if (policy?.untriaged_scripts === "deny")
    items.push(
      configItem(
        "policy.untriaged_scripts",
        "An install that runs lifecycle scripts kit has not triaged is refused.",
        "policy.untriaged_scripts",
      ),
    );
  for (const [vendor, ops] of Object.entries(policy?.agent_writes ?? {}).sort(([a], [b]) =>
    a.localeCompare(b),
  ))
    items.push(
      configItem(
        `policy.agent_writes.${vendor}`,
        ops.length === 0
          ? `Every agent write to ${vendor} is refused.`
          : `An agent write to ${vendor} other than the listed operations is refused.`,
        `policy.agent_writes.${vendor}`,
        { values: [...ops].sort() },
      ),
    );
  if (config.air_gap?.enabled === true)
    items.push(
      configItem(
        "air_gap.enabled",
        "kit makes no request to a public registry, advisory feed or API; it uses the configured mirrors only.",
        "air_gap.enabled",
      ),
    );
  const days = config.supply_chain?.min_release_age_days ?? 14;
  if (days > 0) {
    const hold = config.supply_chain?.min_release_age_enforce !== false;
    items.push(
      configItem(
        "supply_chain.min_release_age_days",
        `A dependency release younger than ${days} day(s) ${hold ? "holds back the triage pass" : "is warned about, not held"}.`,
        "supply_chain.min_release_age_days",
        config.supply_chain?.min_release_age_days === undefined
          ? { reason: "kit default (14 days); not set in .kit.toml" }
          : {},
      ),
    );
  }
  return items;
}

function governanceItems(config: Config): PostureItem[] {
  const gov = config.governance;
  if (!gov) return [];
  const on = gov.enabled === true;
  const off = on ? {} : { in_force: false, reason: "[governance] enabled is not true" };
  const items: PostureItem[] = [];
  for (const env of ["dev", "staging", "prod"] as const) {
    const access = gov.access?.[env];
    if (!access) continue;
    const denied = (["read", "write", "delete"] as const).filter((op) => access[op] === false);
    if (denied.length > 0)
      items.push(
        configItem(
          `governance.access.${env}`,
          `Agent operations of these kinds on ${env} are refused.`,
          `governance.access.${env}`,
          { values: denied, ...off },
        ),
      );
  }
  const ops = gov.approval?.destructive_operations ?? [];
  if (ops.length > 0)
    items.push(
      configItem(
        "governance.approval.destructive_operations",
        "These operations do not run without a person's approval.",
        "governance.approval.destructive_operations",
        { values: [...ops].sort(), ...off },
      ),
    );
  if (gov.approval?.production_writes === true)
    items.push(
      configItem(
        "governance.approval.production_writes",
        "A production write does not run without a person's approval.",
        "governance.approval.production_writes",
        off,
      ),
    );
  if (gov.approval?.secret_rotations === true)
    items.push(
      configItem(
        "governance.approval.secret_rotations",
        "A secret rotation does not run without a person's approval.",
        "governance.approval.secret_rotations",
        off,
      ),
    );
  const limits = gov.agent ?? {};
  for (const key of [
    "max_tokens_per_day",
    "max_operations_per_hour",
    "max_session_minutes",
    "max_tool_calls_per_session",
    "max_child_agents",
  ] as const) {
    const value = limits[key];
    if (typeof value === "number")
      items.push(
        configItem(
          `governance.agent.${key}`,
          `An agent past its limit ${key} = ${value} is refused further operations.`,
          `governance.agent.${key}`,
          off,
        ),
      );
  }
  return items;
}

async function configItems(
  root: string,
): Promise<{ status: PostureReport["sources"]["kit_toml"]; items: PostureItem[] }> {
  if (!existsSync(join(root, KIT_TOML))) return { status: "absent", items: [] };
  try {
    const config = await loadConfig(join(root, KIT_TOML));
    return { status: "present", items: [...policyItems(config), ...governanceItems(config)] };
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
  "gate-egress": "Network egress outside the signed profile scope is blocked before it runs.",
};

function gateItems(root: string, home: string, env: Record<string, unknown>): PostureItem[] {
  const items: PostureItem[] = [];
  const live = withUserGates(gateLiveness(root), home);
  const user = userGateCommands(home).length > 0;
  const problem =
    live.problems.length > 0
      ? { in_force: false, reason: `gate command cannot start: ${live.problems.join("; ")}` }
      : {};
  const claude: [string, boolean][] = [
    ["gate-bash", live.installGate],
    ["gate-env", live.envGate],
    ["gate-egress", live.egressGate],
  ];
  for (const [gate, wired] of claude) {
    if (!wired) continue;
    items.push({
      id: `gate.claude-code.${gate}`,
      forbids: GATE_FORBIDS[gate]!,
      source: "gate:claude-code",
      file: user ? ".claude/settings.json, ~/.claude/settings.json" : ".claude/settings.json",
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
  return {
    schema: "kit-posture/1",
    sources: { kit_toml: config.status, profile: profile.status, protected_paths: prot.status },
    items,
  };
}
