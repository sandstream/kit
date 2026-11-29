/**
 * Codex stores project trust and hook trust in `$CODEX_HOME/config.toml`.
 * Project trust enables the local config layer (`codex-rs/config/src/loader/mod.rs:143-145,1110-1170`).
 * Hook trust requires a matching `[hooks.state."<key>"] trusted_hash` (`discovery.rs:953-960,1072-1089`).
 * The key is `<source path>:<event label>:<group index>:<handler index>` (`codex-rs/hooks/src/lib.rs:126-136`).
 * The hash covers normalized command, event, and matcher data (`discovery.rs:705-735,1045-1070`,
 * Codex commit 8727186a0a0e097f5e4496ba830f5d59c235b88c).
 *
 * kit reports matching records and foreign trust. A program can write the same records as a user.
 * `kit agent-config` records local gate installation in `.codex/.kit-gate-installed`.
 * A confirmed missing shell gate fails liveness when that marker exists.
 */
import { isUtf8 } from "node:buffer";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse as parseToml, type TomlTable } from "smol-toml";
import type { SecurityCheckResult } from "./check-security.js";
import { codexHome } from "./agent-audit-user.js";
import { pathKey, rootKeys } from "./check-pretrusted.js";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { isKitGateCommand } from "./kit-gate-command.js";
import { ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";
import { reportedPositionOrLabels, type FindingSource } from "./reported-source-evidence.js";
import { markTomlStringValues } from "./toml-string-source.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const isMcpGate = (h: { matcher?: string }): boolean => h.matcher === ORCHESTRATION_MCP_MATCHER;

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
  /** The group's matcher: `^Bash$`, or the orchestration MCP tools (src/orchestration-mcp-tools.ts). */
  matcher?: string;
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
    ...(matcher === undefined ? {} : { matcher }),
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
  | { gap: ConfigGap; shown: string; project?: ProjectHooks }
  | { missingShell: true; project?: ProjectHooks };

function observeGate(
  root: string,
  codex: ReturnType<typeof codexHome>,
  installed = false,
  userConfig?: ConfigRead,
): GateObservation | undefined {
  const config = readConfig(join(root, PROJECT_CONFIG));
  if (config.state === "missing") return installed ? { missingShell: true } : undefined;
  if (config.state !== "read") return { gap: config.state, shown: PROJECT_CONFIG };
  const handlers = preToolUseHandlers(config.value);
  const command = ({ handler }: HookHandler) => effectiveCommand(handler, process.platform);
  const hooks = handlers
    .filter((handler) => isKitGateCommand(command(handler), "gate-bash"))
    .map((handler) => gateHook(handler, process.platform));
  const lookalikes = handlers.filter((handler) => isLookalike(command(handler)));
  const project = { config, handlers, lookalikes };
  if (installed && hooks.every(isMcpGate)) return { missingShell: true, project };
  if (hooks.length === 0 && lookalikes.length === 0) return undefined;

  const user = userConfig ?? readConfig(join(codex.dir, "config.toml"));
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
  const observation = observeGate(root, codexHome(home, env));
  return observation && "status" in observation ? observation.status : null;
}

/** The steps a person takes to make Codex run kit's gate; empty when it already runs. Pure. */
export function codexActivationSteps(root: string, status: CodexGateStatus): string[] {
  const steps: string[] = [];
  if (status.hooks.every(isMcpGate)) {
    steps.push(
      "Run `kit agent-config` to add kit's own gate-bash shell hook in .codex/config.toml.",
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
  project?: ProjectHooks,
  status?: CodexGateStatus,
  additional: FindingSource[] = [],
): Partial<SecurityCheckResult> {
  const patterns = new Map(
    (project?.lookalikes ?? []).map((hook) => [
      positionKey(hook),
      "codex-install-gate-hook-lookalike",
    ]),
  );
  for (const hook of status?.hooks ?? []) {
    if (hook.trust !== "trusted")
      patterns.set(positionKey(hook), `codex-install-gate-hook-${hook.trust}`);
  }
  const lines = project && commandLines(project, new Set(patterns.keys()));
  const sources: FindingSource[] = Array.from(patterns, ([position, pattern]) => ({
    severity: "medium",
    evidence: reportedPositionOrLabels(PROJECT_CONFIG, lines?.get(position), pattern),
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
  sources.push(...additional);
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

function codexGateMarkerPath(root: string): string {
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

function codexGateMissingRow(project?: ProjectHooks): SecurityCheckResult {
  const count = project?.lookalikes.length ?? 0;
  const lookalikes = count ? `; ${count} gate-bash look-alike hook(s) there are not kit's` : "";
  return {
    category: "exposure",
    name: "codex install-gate liveness",
    status: "fail",
    severity: "high",
    detail: `kit wired its gate-bash hook into .codex/config.toml on this machine (.codex/.kit-gate-installed), and it is gone${lookalikes}. Codex runs installs ungated`,
    suggestion:
      "Run: kit agent-config (it writes kit's gate-bash hook back into .codex/config.toml); then trust it in Codex and re-run kit check --category security",
    ...findingSources(project, undefined, [
      {
        severity: "high",
        evidence: reportedPositionOrLabels(PROJECT_CONFIG, undefined, "codex-install-gate-missing"),
      },
    ]),
  };
}

/**
 * Fail when kit installed the shell gate and the project config proves it is absent.
 * Report incomplete evidence when the config needed to check trust cannot be read.
 */
export function checkCodexHookTrust(
  root: string,
  home: string,
  env: Record<string, unknown> = process.env,
): SecurityCheckResult[] {
  const codex = codexHome(home, env);
  const user = readConfig(join(codex.dir, "config.toml"));
  const foreign = user.state === "read" ? foreignHookTrustRows(home, codex.shown, user.value) : [];
  const observation = observeGate(root, codex, existsSync(codexGateMarkerPath(root)), user);
  if (!observation) return foreign;
  if ("gap" in observation) return [coverageGap(observation), ...foreign];
  if ("missingShell" in observation) return [codexGateMissingRow(observation.project), ...foreign];
  const { status, project } = observation;
  const shell = status.hooks.filter((hook) => !isMcpGate(hook));
  const steps = codexActivationSteps(root, status);
  if (steps.length === 0) {
    return [
      {
        category: "exposure",
        name: CHECK_NAME,
        status: "pass",
        detail: `${status.shown}/config.toml trusts this project and a trust record matches kit's gate-bash hook hash (kit cannot tell whether a person or a program wrote it)`,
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
    mcp.length > 0 ? "; MCP tools that start an agent run ungated until their hook is trusted" : "";
  return [
    {
      category: "exposure",
      name: CHECK_NAME,
      status: "warn",
      severity: "medium",
      detail: `kit's gate-bash hook in .codex/config.toml: project ${
        status.projectTrusted ? "trusted" : "not trusted"
      }, hook ${states}${lookalikes}. ${runs && status.projectTrusted ? "kit's gate runs" : "Codex installs run ungated"}${mcpNote}`,
      suggestion: steps.join(" "),
      ...findingSources(project, status),
    },
    ...foreign,
  ];
}

/** A `hooks.state` key whose source file holds kit's own gate hook at that event and index. */
function isKitGateKey(key: string): boolean {
  const k = splitHookKey(key);
  if (!k || k.event !== "pre_tool_use" || !isAbsolute(k.path)) return false;
  const config = readConfig(k.path);
  if (config.state !== "read") return false;
  const hook = preToolUseHandlers(config.value).find(
    (h) => h.groupIndex === k.g && h.handlerIndex === k.h,
  );
  return !!hook && isKitGateCommand(effectiveCommand(hook.handler, process.platform), "gate-bash");
}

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
function foreignTrustedHooks(config: TomlTable, home: string): string[] {
  const out: string[] = [];
  for (const [key, state] of hookStates(config)) {
    if (typeof state?.trusted_hash !== "string" || state.enabled === false) continue;
    if (!isKitGateKey(key)) out.push(shownHookKey(key, home));
  }
  return out;
}

/** `kit check` row: warn naming each hook trusted in the Codex user config that is not kit's. */
function foreignHookTrustRows(
  home: string,
  shown: string,
  config: TomlTable,
): SecurityCheckResult[] {
  const hooks = foreignTrustedHooks(config, home);
  if (hooks.length === 0) return [];
  return [
    {
      category: "exposure",
      name: "codex trusted hooks not kit's",
      status: "warn",
      severity: "medium",
      detail: `${hooks.length} hook(s) trusted in ${shown}/config.toml that are not kit's gate: ${hooks.join("; ")}. Codex runs each without asking again; kit cannot tell whether a person or a program wrote the trust`,
      suggestion: `If you did not trust a hook in Codex (/hooks) yourself, remove its [hooks.state."<key>"] entry from ${shown}/config.toml and the plugin or hook that added it: installers can write this record`,
    },
  ];
}
