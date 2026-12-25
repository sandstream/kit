/**
 * Is kit's Codex install gate (`kit gate-bash` in `.codex/config.toml`) one Codex will run?
 *
 * A hook in a Codex config file does not run because it is in the file. Codex (openai/codex at
 * 8727186a0a0e097f5e4496ba830f5d59c235b88c) needs two approvals, both stored in the USER config
 * (`$CODEX_HOME/config.toml`), never in the project:
 *
 *   1. Project trust. A project `.codex/config.toml` layer is loaded but disabled until the
 *      project is trusted (`codex-rs/config/src/loader/mod.rs:143-145`), stored as
 *      `[projects."<path>"] trust_level = "trusted"` (`loader/mod.rs:1110-1170`).
 *   2. Hook trust. Each non-managed hook runs only when its trust status is `Trusted`
 *      (`codex-rs/hooks/src/engine/discovery.rs:953-960`): the user layer holds
 *      `[hooks.state."<key>"] trusted_hash = "sha256:…"` (`codex-rs/hooks/src/config_rules.rs:23-40`)
 *      and it equals the hook's current hash (`discovery.rs:1072-1089`). Any change to the
 *      matcher or the handler changes the hash, and the hook stops running again (`Modified`).
 *
 * The key is `<source path>:<event label>:<group index>:<handler index>`
 * (`codex-rs/hooks/src/lib.rs:126-136`), the source path being the project's `.codex/config.toml`
 * (`discovery.rs:456-465`). The hash is `version_for_toml` (`codex-rs/config/src/fingerprint.rs:56-69`:
 * SHA-256 of the key-sorted compact JSON) over `{event_name, matcher, hooks: [normalized handler]}`
 * (`discovery.rs:1045-1070`), the handler normalized as in `discovery.rs:705-735`.
 *
 * kit reads this and reports it. It never writes `trusted_hash`: trusting a hook is the user's
 * decision, made in Codex (`/hooks`, or the startup hook review). But any program can write the same
 * record: Postman's desktop installer read its own hook's hash from `codex app-server` and wrote it
 * as `trusted_hash` (kit-research `postman-agent-plugin-auto-install-vs-kit`). So a pass says only
 * that a trust record matches kit's hook hash, never that a person trusted it, and every trusted
 * hook in the user config that is not kit's gate is named in a row of its own.
 *
 * Liveness (kit-research `agent-vm-yolo-herdr-paseo-vs-kit`): `kit agent-config` records that it
 * wired the gate in a machine-local marker, `.codex/.kit-gate-installed`, as it does for Claude
 * Code's gates. Where the marker is present and kit's gate is gone from `.codex/config.toml`, the
 * row fails and names `kit agent-config`; before, the row disappeared and `kit check` went quieter.
 * No marker and no gate: kit never wired it here, and there is no row.
 *
 * kit's opt-in `gate-egress` hook (`kit agent-config --broker-gate`, src/agent-config-codex-egress.ts)
 * is kit's too: the trust steps and the trust row name it, and a trust record for it is not a
 * foreign hook. Liveness still keys off gate-bash alone.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { SecurityCheckResult } from "./security-types.js";
import { codexHome } from "./agent-audit-user.js";
import { codexTrusts, pathKey, rootKeys } from "./check-pretrusted.js";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { isKitGateCommand } from "./kit-gate-command.js";
import { isOrchestrationMatcher } from "./orchestration-mcp-tools.js";

/** kit's gate for the MCP tools that start an agent, as opposed to its shell gate. Pure. */
const isMcpGate = (h: { matcher?: string }): boolean => isOrchestrationMatcher(h.matcher);

/** Codex's default command-hook timeout in seconds (`discovery.rs:1040`). */
const DEFAULT_TIMEOUT_SEC = 600;
/** `DEFAULT_HOOK_OUTPUT_TOKEN_LIMIT` (`codex-rs/hooks/src/output_spill.rs:13`), dropped from the hash. */
const DEFAULT_CONTEXT_LIMIT = 2500;

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

/** serde_json's `sort_all_objects` + compact `to_vec`: keys in byte order at every depth. Pure. */
export function canonicalJson(value: Json): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/** `version_for_toml`: `sha256:` + hex SHA-256 of the canonical JSON. Pure. */
export function codexVersionHash(value: Json): string {
  return `sha256:${createHash("sha256").update(canonicalJson(value)).digest("hex")}`;
}

/** A `[[hooks.<Event>.hooks]]` command handler as written in TOML. */
export interface CodexCommandHandler {
  type?: unknown;
  command?: unknown;
  commandWindows?: unknown;
  command_windows?: unknown;
  timeout?: unknown;
  async?: unknown;
  statusMessage?: unknown;
  onFailure?: unknown;
  additionalContextLimit?: unknown;
}

/**
 * The trust hash Codex computes for one command handler of a `PreToolUse` group. `platform`
 * picks `commandWindows` over `command` on Windows, as Codex does (`discovery.rs:690-694`). Pure.
 */
export function codexCommandHookHash(
  eventLabel: string,
  matcher: string | undefined,
  handler: CodexCommandHandler,
  platform: NodeJS.Platform = process.platform,
): string {
  const windowsCommand = handler.commandWindows ?? handler.command_windows;
  const command =
    platform === "win32" && typeof windowsCommand === "string" ? windowsCommand : handler.command;
  const timeout = typeof handler.timeout === "number" ? Math.max(1, handler.timeout) : null;
  const normalized: { [k: string]: Json } = {
    type: "command",
    command: String(command ?? ""),
    timeout: timeout ?? DEFAULT_TIMEOUT_SEC,
    async: handler.async === true,
  };
  if (typeof handler.statusMessage === "string") normalized.statusMessage = handler.statusMessage;
  if (handler.onFailure === "continue" || handler.onFailure === "block") {
    normalized.onFailure = handler.onFailure;
  }
  if (
    typeof handler.additionalContextLimit === "number" &&
    handler.additionalContextLimit !== DEFAULT_CONTEXT_LIMIT
  ) {
    normalized.additionalContextLimit = handler.additionalContextLimit;
  }
  const identity: { [k: string]: Json } = { event_name: eventLabel, hooks: [normalized] };
  if (matcher !== undefined) identity.matcher = matcher;
  return codexVersionHash(identity);
}

/** The kit gates kit writes into a Codex config: the install gate, the MCP gate and the opt-in egress gate. */
const CODEX_KIT_GATES = ["gate-bash", "gate-egress", "gate-mcp"] as const;
export type CodexKitGate = (typeof CODEX_KIT_GATES)[number];

/** One kit gate handler in a project `.codex/config.toml`, with its Codex key and hash. */
export interface CodexGateHook {
  /** Which kit gate the handler runs. */
  gate: CodexKitGate;
  groupIndex: number;
  handlerIndex: number;
  hash: string;
  /** The exact command Codex will show in /hooks, and the user is asked to trust. */
  command: string;
  /** The group's matcher: `^Bash$`, or the orchestration MCP tools (src/orchestration-mcp-tools.ts). */
  matcher?: string;
}

/** PreToolUse command handlers in a Codex config's text, with their indexes. Pure. */
function preToolUseHandlers(
  configToml: string,
): { groupIndex: number; handlerIndex: number; matcher?: string; handler: CodexCommandHandler }[] {
  let cfg: unknown;
  try {
    cfg = parseToml(configToml);
  } catch {
    return [];
  }
  const groups = (cfg as { hooks?: { PreToolUse?: unknown } })?.hooks?.PreToolUse;
  if (!Array.isArray(groups)) return [];
  const found: ReturnType<typeof preToolUseHandlers> = [];
  groups.forEach((group: { matcher?: unknown; hooks?: unknown }, groupIndex) => {
    if (!Array.isArray(group?.hooks)) return;
    const matcher = typeof group.matcher === "string" ? group.matcher : undefined;
    group.hooks.forEach((handler: CodexCommandHandler, handlerIndex) => {
      if (handler?.type !== "command" || typeof handler.command !== "string") return;
      found.push({ groupIndex, handlerIndex, matcher, handler });
    });
  });
  return found;
}

/** The command Codex runs for a handler on `platform` (`discovery.rs:690-694`). Pure. */
function effectiveCommand(handler: CodexCommandHandler, platform: NodeJS.Platform): string {
  const windows = handler.commandWindows ?? handler.command_windows;
  return platform === "win32" && typeof windows === "string" ? windows : String(handler.command);
}

/**
 * kit's own `gate-bash` PreToolUse handlers: the command Codex runs is exactly a line kit writes
 * (src/kit-gate-command.ts). A handler that only mentions gate-bash is not kit's, and kit never
 * asks the user to trust it. Pure.
 */
export function codexGateHooks(
  configToml: string,
  platform: NodeJS.Platform = process.platform,
): CodexGateHook[] {
  return codexKitHooks(configToml, platform).filter((h) => h.gate === "gate-bash");
}

/**
 * kit's own PreToolUse handlers: `gate-bash`, `gate-mcp` and the opt-in `gate-egress`
 * (`kit agent-config --broker-gate`), each the exact line kit writes. Pure.
 */
export function codexKitHooks(
  configToml: string,
  platform: NodeJS.Platform = process.platform,
): CodexGateHook[] {
  const gateOf = (command: string): CodexKitGate | null =>
    CODEX_KIT_GATES.find((gate) => isKitGateCommand(command, gate)) ?? null;
  return preToolUseHandlers(configToml).flatMap(
    ({ groupIndex, handlerIndex, matcher, handler }) => {
      const command = effectiveCommand(handler, platform);
      const gate = gateOf(command);
      if (gate === null) return [];
      return [
        {
          gate,
          groupIndex,
          handlerIndex,
          hash: codexCommandHookHash("pre_tool_use", matcher, handler, platform),
          command,
          ...(matcher === undefined ? {} : { matcher }),
        },
      ];
    },
  );
}

/** PreToolUse handlers that mention gate-bash but are not a line kit writes. Pure. */
export function codexLookalikeCount(
  configToml: string,
  platform: NodeJS.Platform = process.platform,
): number {
  return preToolUseHandlers(configToml).filter(({ handler }) => {
    const command = effectiveCommand(handler, platform);
    return (
      commandIncludesSubcommand(command, "gate-bash") && !isKitGateCommand(command, "gate-bash")
    );
  }).length;
}

/** `[hooks.state."<key>"]` entries of a user config, keyed by Codex's own key string. Pure. */
function hookStates(userToml: string): Map<string, { trusted_hash?: unknown; enabled?: unknown }> {
  let cfg: unknown;
  try {
    cfg = parseToml(userToml);
  } catch {
    return new Map();
  }
  const state = (cfg as { hooks?: { state?: unknown } })?.hooks?.state;
  if (!state || typeof state !== "object") return new Map();
  return new Map(Object.entries(state as Record<string, { trusted_hash?: unknown }>));
}

/** Split `<path>:<event>:<g>:<h>` from the right (a Windows path holds a `:`). Pure. */
function splitHookKey(key: string): { path: string; event: string; g: number; h: number } | null {
  const m = /^(.*):([a-z_]+):(\d+):(\d+)$/.exec(key.trim());
  if (!m) return null;
  return { path: m[1], event: m[2], g: Number(m[3]), h: Number(m[4]) };
}

export type CodexHookTrust = "trusted" | "untrusted" | "modified" | "disabled";

/** The trust of one gate hook, read from the user config's text. `configKeys` are the
 *  comparison keys of the project's `.codex/config.toml` path. Pure. */
function codexHookTrust(
  hook: CodexGateHook,
  userToml: string,
  configKeys: Set<string>,
): CodexHookTrust {
  for (const [key, state] of hookStates(userToml)) {
    const k = splitHookKey(key);
    if (!k || k.event !== "pre_tool_use") continue;
    if (k.g !== hook.groupIndex || k.h !== hook.handlerIndex) continue;
    if (!configKeys.has(pathKey(k.path))) continue;
    if (state?.enabled === false) return "disabled";
    if (typeof state?.trusted_hash !== "string") return "untrusted";
    return state.trusted_hash === hook.hash ? "trusted" : "modified";
  }
  return "untrusted";
}

function readText(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

/** The keys a project's `.codex/config.toml` can appear under in a hook-state key. */
function configPathKeys(root: string): Set<string> {
  return filePathKeys(join(root, ".codex", "config.toml"));
}

/**
 * kit's gate hooks in the Codex config file at `file` (text `text`), each with the trust the user
 * config `userToml` gives it. For the user layer both are `$CODEX_HOME/config.toml`.
 */
export function codexGateTrust(
  file: string,
  text: string,
  userToml: string,
): (CodexGateHook & { trust: CodexHookTrust })[] {
  const keys = filePathKeys(file);
  return codexKitHooks(text).map((h) => ({ ...h, trust: codexHookTrust(h, userToml, keys) }));
}

/** The keys a config file can appear under in a hook-state key: as given, resolved and real. */
function filePathKeys(file: string): Set<string> {
  const paths = [file, resolve(file)];
  try {
    paths.push(realpathSync(file));
  } catch {
    // a missing file still matches by its given path
  }
  return new Set(paths.map((p) => pathKey(p)));
}

/** What Codex will do with kit's gate in `root`; null when kit's Codex gate is not there. */
export interface CodexGateStatus {
  projectTrusted: boolean;
  /** Handlers that mention gate-bash but are not kit's: never to be trusted as kit's gate. */
  lookalikes: number;
  hooks: (CodexGateHook & { trust: CodexHookTrust })[];
  /** The user config directory as shown: `~/.codex`, or the folder `$CODEX_HOME` names. */
  shown: string;
}

export function codexGateStatus(
  root: string,
  home: string,
  env: Record<string, unknown> = process.env,
): CodexGateStatus | null {
  const project = readText(join(root, ".codex", "config.toml"));
  if (project === null) return null;
  const hooks = codexKitHooks(project);
  const lookalikes = codexLookalikeCount(project);
  if (hooks.length === 0 && lookalikes === 0) return null;
  const codex = codexHome(home, env);
  const user = readText(join(codex.dir, "config.toml")) ?? "";
  const keys = configPathKeys(root);
  return {
    projectTrusted: codexTrusts(user, rootKeys(root)),
    lookalikes,
    hooks: hooks.map((h) => ({ ...h, trust: codexHookTrust(h, user, keys) })),
    shown: codex.shown === "$CODEX_HOME" ? `${codex.dir} ($CODEX_HOME)` : codex.shown,
  };
}

/** The steps a person takes to make Codex run kit's gate; empty when it already runs. Pure. */
export function codexActivationSteps(root: string, status: CodexGateStatus): string[] {
  const steps: string[] = [];
  if (!status.hooks.some((h) => h.gate === "gate-bash")) {
    steps.push(
      "Run `kit agent-config` to add kit's own gate-bash hook; the one in .codex/config.toml is not kit's.",
    );
  }
  if (!status.projectTrusted) {
    steps.push(
      `Codex ignores .codex/config.toml until you trust this project: start \`codex\` in ${root} and accept the trust prompt (Codex stores it in config.toml in ${status.shown}).`,
    );
  }
  const pending = status.hooks.filter((h) => h.trust !== "trusted");
  if (pending.length > 0) {
    const why = pending.some((h) => h.trust === "modified")
      ? "the hook changed after you trusted it, so Codex stopped running it"
      : pending.some((h) => h.trust === "disabled")
        ? "the hook is turned off in Codex"
        : "Codex runs a new hook only after you trust it";
    const commands = [...new Set(pending.map((h) => `\`${h.command}\``))].join(" or ");
    const matchers = pending.map((h) => `\`${h.matcher ?? ""}\``).join(" and ");
    steps.push(
      `In Codex, open /hooks (or answer the startup hook review) and trust the PreToolUse hook(s) in .codex/config.toml whose command is exactly ${commands} (matcher ${matchers}): ${why}. Trust no other hook as kit's gate.`,
    );
  }
  if (status.lookalikes > 0) {
    steps.push(
      `Do not trust the ${status.lookalikes} other PreToolUse hook(s) in .codex/config.toml that mention gate-bash: their command is not one kit writes. Read them, and remove any you did not add.`,
    );
  }
  if (steps.length > 0) {
    steps.push(
      "Then run `kit check --category security` and confirm the row `codex install-gate trust` passes. kit never writes the trust itself.",
    );
  }
  return steps;
}

/** Machine-local marker that `kit agent-config` wired kit's Codex gate here (beside the config). */
export function codexGateMarkerPath(root: string): string {
  return join(root, ".codex", ".kit-gate-installed");
}

/** Record that kit's Codex gate is wired here (best-effort; never throws). */
export function markCodexGateInstalled(root: string): void {
  try {
    writeFileSync(codexGateMarkerPath(root), new Date().toISOString() + "\n");
  } catch {
    /* advisory: a failed marker never fails the install */
  }
}

/** The fail row for a Codex gate kit wired here that is gone now. */
function codexGateMissingRow(status: CodexGateStatus | null): SecurityCheckResult {
  const lookalikes = status?.lookalikes
    ? `; ${status.lookalikes} gate-bash look-alike hook(s) there are not kit's`
    : "";
  return {
    category: "exposure",
    name: "codex install-gate liveness",
    status: "fail",
    severity: "high",
    detail: `kit wired its gate-bash hook into .codex/config.toml on this machine (.codex/.kit-gate-installed), and it is gone${lookalikes}. Codex runs installs ungated`,
    suggestion:
      "Run: kit agent-config (it writes kit's gate-bash hook back into .codex/config.toml); then trust it in Codex and re-run kit check --category security",
  };
}

/**
 * `kit check` rows: fail when kit wired its Codex gate here and it is gone; warn while it is present
 * but not one Codex will run.
 */
export function checkCodexHookTrust(
  root: string,
  home: string,
  env: Record<string, unknown> = process.env,
): SecurityCheckResult[] {
  const status = codexGateStatus(root, home, env);
  const foreign = foreignHookTrustRows(home, env);
  // The shell gate is the one liveness keys off; the MCP-tool gate alone does not gate installs,
  // and the opt-in egress gate does not either.
  const shell = status?.hooks.filter((h) => h.gate === "gate-bash" && !isMcpGate(h)) ?? [];
  if (!shell.length && existsSync(codexGateMarkerPath(root))) {
    return [codexGateMissingRow(status), ...foreign];
  }
  if (!status) return foreign;
  const steps = codexActivationSteps(root, status);
  if (steps.length === 0) {
    return [
      {
        category: "exposure",
        name: "codex install-gate trust",
        status: "pass",
        detail: `config.toml in ${status.shown} trusts this project and a trust record matches kit's ${gatesNamed(status)} (kit cannot tell whether a person or a program wrote it)`,
      },
      ...foreign,
    ];
  }
  const states = status.hooks.map((h) => h.trust).join(", ") || "not kit's";
  const lookalikes =
    status.lookalikes > 0 ? `; ${status.lookalikes} gate-bash look-alike hook(s), not kit's` : "";
  const runs = shell.length > 0 && shell.every((h) => h.trust === "trusted");
  const mcp = status.hooks.filter((h) => isMcpGate(h) && h.trust !== "trusted");
  const mcpNote =
    (mcp.length > 0
      ? "; MCP tools that start an agent run ungated until their hook is trusted"
      : "") +
    mcpGateNote(status) +
    egressNote(status);
  return [
    {
      category: "exposure",
      name: "codex install-gate trust",
      status: "warn",
      severity: "medium",
      detail: `kit's gate-bash hook in .codex/config.toml: project ${
        status.projectTrusted ? "trusted" : "not trusted"
      }, hook ${states}${lookalikes}. ${runs && status.projectTrusted ? "kit's gate runs" : "Codex installs run ungated"}${mcpNote}`,
      suggestion: steps.join(" "),
    },
    ...foreign,
  ];
}

/** kit's gates wired in the project config, as the pass row names their hashes. Pure. */
function gatesNamed(status: CodexGateStatus): string {
  const gates = [...new Set(status.hooks.map((h) => h.gate))];
  return `${gates.join(" and ")} hook ${gates.length > 1 ? "hashes" : "hash"}`;
}

/** What a gate-mcp hook Codex will not run leaves open, or "" when there is none. Pure. */
function mcpGateNote(status: CodexGateStatus): string {
  const mcp = status.hooks.filter((h) => h.gate === "gate-mcp");
  if (mcp.length === 0 || (status.projectTrusted && mcp.every((h) => h.trust === "trusted")))
    return "";
  return "; MCP tool calls go unchecked until kit's gate-mcp hook runs";
}

/** What an egress hook Codex will not run leaves open, or "" when there is none. Pure. */
function egressNote(status: CodexGateStatus): string {
  const egress = status.hooks.filter((h) => h.gate === "gate-egress");
  if (egress.length === 0) return "";
  if (status.projectTrusted && egress.every((h) => h.trust === "trusted")) return "";
  return "; network targets in Codex shell commands go unchecked until kit's gate-egress hook runs";
}

/** A `hooks.state` key whose source file holds kit's own gate hook at that event and index. */
function isKitGateKey(key: string): boolean {
  const k = splitHookKey(key);
  if (!k || k.event !== "pre_tool_use") return false;
  const text = readText(k.path);
  if (text === null) return false;
  return codexKitHooks(text).some((h) => h.groupIndex === k.g && h.handlerIndex === k.h);
}

/** A hook-state key as shown: its source with the home as `~`, and its event. Pure. */
function shownHookKey(key: string, home: string): string {
  const k = splitHookKey(key);
  if (!k) return key;
  // A plugin's key names `<plugin>@<marketplace>:<file>`, not a path: shown as written.
  const rel = isAbsolute(k.path) ? relative(home, k.path) : "..";
  const inHome = rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
  const source = inHome ? `~/${rel.split(sep).join("/")}` : k.path;
  return `${source} (${k.event})`;
}

/**
 * The hooks the user config trusts (`[hooks.state."<key>"] trusted_hash`, not turned off) that are
 * not kit's gate: a plugin's hook (`<plugin>@<marketplace>:<file>:<event>:<g>:<h>`), a hook in
 * `hooks.json` or another project's config. Each is shown by its source and event.
 */
function foreignTrustedHooks(userToml: string, home: string): string[] {
  const out: string[] = [];
  for (const [key, state] of hookStates(userToml)) {
    if (typeof state?.trusted_hash !== "string" || state.enabled === false) continue;
    if (!isKitGateKey(key)) out.push(shownHookKey(key, home));
  }
  return out;
}

/** `kit check` row: warn naming each hook trusted in the Codex user config that is not kit's. */
function foreignHookTrustRows(home: string, env: Record<string, unknown>): SecurityCheckResult[] {
  const codex = codexHome(home, env);
  const hooks = foreignTrustedHooks(readText(join(codex.dir, "config.toml")) ?? "", home);
  if (hooks.length === 0) return [];
  return [
    {
      category: "exposure",
      name: "codex trusted hooks not kit's",
      status: "warn",
      severity: "medium",
      detail: `${hooks.length} hook(s) trusted in ${codex.shown}/config.toml that are not kit's gate: ${hooks.join("; ")}. Codex runs each without asking again; kit cannot tell whether a person or a program wrote the trust`,
      suggestion: `If you did not trust a hook in Codex (/hooks) yourself, remove its [hooks.state."<key>"] entry from ${codex.shown}/config.toml and the plugin or hook that added it: installers can write this record`,
    },
  ];
}
