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
 * decision, made in Codex (`/hooks`, or the startup hook review).
 */
import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { parse as parseToml, type TomlTable } from "smol-toml";
import type { SecurityCheckResult } from "./check-security.js";
import { codexHome } from "./agent-audit-user.js";
import { pathKey, rootKeys } from "./check-pretrusted.js";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { isKitGateCommand } from "./kit-gate-command.js";
import { reportedPositionOrLabels, type FindingSource } from "./reported-source-evidence.js";
import { markTomlStringValues } from "./toml-string-source.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

/** Codex's default command-hook timeout in seconds (`discovery.rs:1040`). */
const DEFAULT_TIMEOUT_SEC = 600;
/** `DEFAULT_HOOK_OUTPUT_TOKEN_LIMIT` (`codex-rs/hooks/src/output_spill.rs:13`), dropped from the hash. */
const DEFAULT_CONTEXT_LIMIT = 2500;
const PROJECT_CONFIG = ".codex/config.toml";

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

function effectiveCommandKey(handler: CodexCommandHandler, platform: NodeJS.Platform) {
  if (platform !== "win32") return "command";
  if (typeof handler.commandWindows === "string") return "commandWindows";
  if (handler.commandWindows == null && typeof handler.command_windows === "string")
    return "command_windows";
  return "command";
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
  const command = handler[effectiveCommandKey(handler, platform)];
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

/** One `kit gate-bash` handler in a project `.codex/config.toml`, with its Codex key and hash. */
export interface CodexGateHook {
  groupIndex: number;
  handlerIndex: number;
  hash: string;
  /** The exact command Codex will show in /hooks, and the user is asked to trust. */
  command: string;
}

type HookHandler = {
  groupIndex: number;
  handlerIndex: number;
  matcher?: string;
  handler: CodexCommandHandler;
};

function tryParseConfig(text: string): TomlTable | undefined {
  try {
    return parseToml(text);
  } catch {
    return undefined;
  }
}

/** PreToolUse command handlers in a parsed Codex config, with their indexes. Pure. */
function preToolUseHandlers(cfg: TomlTable | undefined): HookHandler[] {
  const groups = (cfg as { hooks?: { PreToolUse?: unknown } })?.hooks?.PreToolUse;
  if (!Array.isArray(groups)) return [];
  const found: HookHandler[] = [];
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
  return String(handler[effectiveCommandKey(handler, platform)]);
}

function gateHook(
  { groupIndex, handlerIndex, matcher, handler }: HookHandler,
  platform: NodeJS.Platform,
): CodexGateHook {
  return {
    groupIndex,
    handlerIndex,
    hash: codexCommandHookHash("pre_tool_use", matcher, handler, platform),
    command: effectiveCommand(handler, platform),
  };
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
  return preToolUseHandlers(tryParseConfig(configToml))
    .filter(({ handler }) => isKitGateCommand(effectiveCommand(handler, platform), "gate-bash"))
    .map((handler) => gateHook(handler, platform));
}

function isLookalike(command: string): boolean {
  return commandIncludesSubcommand(command, "gate-bash") && !isKitGateCommand(command, "gate-bash");
}

/** PreToolUse handlers that mention gate-bash but are not a line kit writes. Pure. */
export function codexLookalikeCount(
  configToml: string,
  platform: NodeJS.Platform = process.platform,
): number {
  return preToolUseHandlers(tryParseConfig(configToml)).filter(({ handler }) =>
    isLookalike(effectiveCommand(handler, platform)),
  ).length;
}

type HookState = { trusted_hash?: unknown; enabled?: unknown };

/** `[hooks.state."<key>"]` entries of a user config, keyed by Codex's own key string. Pure. */
function hookStates(cfg: TomlTable | undefined): [string, HookState][] {
  const state = (cfg as { hooks?: { state?: unknown } })?.hooks?.state;
  return Object.entries((state ?? {}) as Record<string, HookState>);
}

function projectIsTrusted(cfg: TomlTable | undefined, keys: Set<string>): boolean {
  const projects = (cfg as { projects?: Record<string, { trust_level?: unknown }> })?.projects;
  return Object.entries(projects ?? {}).some(
    ([project, settings]) => keys.has(pathKey(project)) && settings?.trust_level === "trusted",
  );
}

/** Split `<path>:<event>:<g>:<h>` from the right (a Windows path holds a `:`). Pure. */
function splitHookKey(key: string): { path: string; event: string; g: number; h: number } | null {
  const m = /^(.*):([a-z_]+):(\d+):(\d+)$/.exec(key.trim());
  if (!m) return null;
  return { path: m[1], event: m[2], g: Number(m[3]), h: Number(m[4]) };
}

export type CodexHookTrust = "trusted" | "untrusted" | "modified" | "disabled";

/** The trust of one gate hook, read from the parsed user config. `configKeys` are the
 *  comparison keys of the project's `.codex/config.toml` path. Pure. */
function codexHookTrust(
  hook: CodexGateHook,
  states: [string, HookState][],
  configKeys: Set<string>,
): CodexHookTrust {
  for (const [key, state] of states) {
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

type ConfigGap = "partial" | "unavailable";
type ReadConfig = { state: "read"; text: string; value: TomlTable; target: string };
type ConfigRead = ReadConfig | { state: "missing" } | { state: ConfigGap };

function readConfig(path: string): ConfigRead {
  try {
    if (!lstatSync(path, { throwIfNoEntry: false })) return { state: "missing" };
    const target = realpathSync(path);
    const entry = lstatSync(target, { bigint: true });
    if (!entry.isFile()) return { state: "unavailable" };
    const bytes = readRegularFileBytesIfPresent(target, undefined, entry);
    if (!bytes || realpathSync(path) !== target) return { state: "unavailable" };
    if (!isUtf8(bytes)) return { state: "partial" };
    const text = bytes.toString("utf8");
    const value = tryParseConfig(text);
    return value ? { state: "read", text, value, target } : { state: "partial" };
  } catch {
    return { state: "unavailable" };
  }
}

/** The keys a project's `.codex/config.toml` can appear under in a hook-state key. */
function configPathKeys(root: string, target: string): Set<string> {
  const file = join(root, PROJECT_CONFIG);
  return new Set([file, resolve(file), target].map((path) => pathKey(path)));
}

/** What Codex will do with kit's gate in `root`; null when kit's Codex gate is not there. */
export interface CodexGateStatus {
  projectTrusted: boolean;
  /** Handlers that mention gate-bash but are not kit's: never to be trusted as kit's gate. */
  lookalikes: number;
  hooks: (CodexGateHook & { trust: CodexHookTrust })[];
  /** How the user config was named in output (`~/.codex` or `$CODEX_HOME`). */
  shown: string;
}

type ProjectHooks = {
  config: ReadConfig;
  handlers: HookHandler[];
  lookalikes: HookHandler[];
};

type GateObservation =
  | { status: CodexGateStatus; project: ProjectHooks }
  | { gap: ConfigGap; shown: string; project?: ProjectHooks };

function observeGate(
  root: string,
  home: string,
  env: Record<string, unknown>,
): GateObservation | undefined {
  const config = readConfig(join(root, PROJECT_CONFIG));
  if (config.state === "missing") return undefined;
  if (config.state !== "read") return { gap: config.state, shown: PROJECT_CONFIG };
  const handlers = preToolUseHandlers(config.value);
  const command = ({ handler }: HookHandler) => effectiveCommand(handler, process.platform);
  const hooks = handlers
    .filter((handler) => isKitGateCommand(command(handler), "gate-bash"))
    .map((handler) => gateHook(handler, process.platform));
  const lookalikes = handlers.filter((handler) => isLookalike(command(handler)));
  if (hooks.length === 0 && lookalikes.length === 0) return undefined;

  const project = { config, handlers, lookalikes };
  const codex = codexHome(home, env);
  const user = readConfig(join(codex.dir, "config.toml"));
  if (user.state === "partial" || user.state === "unavailable")
    return { gap: user.state, shown: `${codex.shown}/config.toml`, project };
  const settings = user.state === "read" ? user.value : undefined;
  const states = hookStates(settings);
  const keys = configPathKeys(root, config.target);
  return {
    status: {
      projectTrusted: projectIsTrusted(settings, rootKeys(root)),
      lookalikes: lookalikes.length,
      hooks: hooks.map((hook) => ({ ...hook, trust: codexHookTrust(hook, states, keys) })),
      shown: codex.shown,
    },
    project,
  };
}

export function codexGateStatus(
  root: string,
  home: string,
  env: Record<string, unknown> = process.env,
): CodexGateStatus | null {
  const observation = observeGate(root, home, env);
  return observation && "status" in observation ? observation.status : null;
}

/** The steps a person takes to make Codex run kit's gate; empty when it already runs. Pure. */
export function codexActivationSteps(root: string, status: CodexGateStatus): string[] {
  const steps: string[] = [];
  if (status.hooks.length === 0) {
    steps.push(
      "Run `kit agent-config` to add kit's own gate-bash hook; the one in .codex/config.toml is not kit's.",
    );
  }
  if (!status.projectTrusted) {
    steps.push(
      `Codex ignores .codex/config.toml until you trust this project: start \`codex\` in ${root} and accept the trust prompt (Codex stores it in ${status.shown}/config.toml).`,
    );
  }
  const pending = status.hooks.filter((h) => h.trust !== "trusted");
  if (pending.length > 0) {
    const why = pending.some((h) => h.trust === "modified")
      ? "the hook changed after you trusted it, so Codex stopped running it"
      : pending.some((h) => h.trust === "disabled")
        ? "the hook is turned off in Codex"
        : "Codex runs a new hook only after you trust it";
    const commands = pending.map((h) => `\`${h.command}\``).join(" or ");
    steps.push(
      `In Codex, open /hooks (or answer the startup hook review) and trust the PreToolUse hook in .codex/config.toml whose command is exactly ${commands}: ${why}. Trust no other hook as kit's gate.`,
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

const CHECK_NAME = "codex install-gate trust";

type HookPosition = Pick<HookHandler, "groupIndex" | "handlerIndex">;

function positionKey({ groupIndex, handlerIndex }: HookPosition): string {
  return `${groupIndex}:${handlerIndex}`;
}

/** Reparse marked values and accept a line only at the matching effective command field. */
function commandLines(project: ProjectHooks, positions: ReadonlySet<string>): Map<string, number> {
  const platform = process.platform;
  const handlers = project.handlers.filter((handler) => positions.has(positionKey(handler)));
  const values = new Set(handlers.map(({ handler }) => effectiveCommand(handler, platform)));
  const reserved = new Set(
    project.handlers.map(({ handler }) => effectiveCommand(handler, platform)),
  );
  const { text, marks } = markTomlStringValues(project.config.text, values, reserved);
  const marked = new Map(
    preToolUseHandlers(tryParseConfig(text)).map((hook) => [positionKey(hook), hook.handler]),
  );
  const lines = new Map<string, number>();
  for (const hook of handlers) {
    const position = positionKey(hook);
    const key = effectiveCommandKey(hook.handler, platform);
    const value = marked.get(position)?.[key];
    const mark = typeof value === "string" ? marks.get(value) : undefined;
    if (mark && mark.value === hook.handler[key]) lines.set(position, mark.line);
  }
  return lines;
}

function findingSources(
  project: ProjectHooks,
  status?: CodexGateStatus,
): Partial<SecurityCheckResult> {
  const patterns = new Map(
    project.lookalikes.map((hook) => [positionKey(hook), "codex-install-gate-hook-lookalike"]),
  );
  for (const hook of status?.hooks ?? []) {
    if (hook.trust !== "trusted")
      patterns.set(positionKey(hook), `codex-install-gate-hook-${hook.trust}`);
  }
  const lines = commandLines(project, new Set(patterns.keys()));
  const sources: FindingSource[] = Array.from(patterns, ([position, pattern]) => ({
    severity: "medium",
    evidence: reportedPositionOrLabels(PROJECT_CONFIG, lines.get(position), pattern),
  }));
  if (status && !status.projectTrusted) {
    sources.push({
      severity: "medium",
      evidence: reportedPositionOrLabels(
        `${status.shown}/config.toml`,
        undefined,
        "codex-install-gate-project-untrusted",
      ),
    });
  }
  if (sources.length === 0) return {};
  const located = sources.filter(({ evidence }) => evidence.status === "located").length;
  return {
    hasFindings: true,
    expectedLocatedFindingCount: located,
    expectedReportedFindingCount: sources.length - located,
    findingSources: sources,
  };
}

function coverageGap(
  observation: Extract<GateObservation, { gap: ConfigGap }>,
): SecurityCheckResult {
  const { gap, shown, project } = observation;
  const reason = gap === "unavailable" ? "could not be read" : "could not be parsed";
  return {
    category: "exposure",
    name: CHECK_NAME,
    status: "warn",
    severity: "medium",
    didNotRun: true,
    scanIncomplete: true,
    evidenceStatus: gap,
    detail: `Codex install-gate trust is unverified because ${shown} ${reason}`,
    ...(project && findingSources(project)),
  };
}

/** `kit check` row: report observed trust findings or a gap in the trust check. */
export function checkCodexHookTrust(
  root: string,
  home: string,
  env: Record<string, unknown> = process.env,
): SecurityCheckResult[] {
  const observation = observeGate(root, home, env);
  if (!observation) return [];
  if ("gap" in observation) return [coverageGap(observation)];
  const { status, project } = observation;
  const steps = codexActivationSteps(root, status);
  if (steps.length === 0) {
    return [
      {
        category: "exposure",
        name: CHECK_NAME,
        status: "pass",
        detail: `Codex trusts this project and kit's gate-bash hook (${status.shown}/config.toml)`,
      },
    ];
  }
  const states = status.hooks.map((h) => h.trust).join(", ") || "not kit's";
  const lookalikes =
    status.lookalikes > 0 ? `; ${status.lookalikes} gate-bash look-alike hook(s), not kit's` : "";
  const runs = status.hooks.length > 0 && status.hooks.every((h) => h.trust === "trusted");
  return [
    {
      category: "exposure",
      name: CHECK_NAME,
      status: "warn",
      severity: "medium",
      detail: `kit's gate-bash hook in .codex/config.toml: project ${
        status.projectTrusted ? "trusted" : "not trusted"
      }, hook ${states}${lookalikes}. ${runs && status.projectTrusted ? "kit's gate runs" : "Codex installs run ungated"}`,
      suggestion: steps.join(" "),
      ...findingSources(project, status),
    },
  ];
}
