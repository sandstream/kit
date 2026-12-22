/**
 * `kit agent-config --user` for Codex: kit's `gate-bash` PreToolUse hook in the user config,
 * `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`), so a project kit never set up is gated
 * too. kit-research `rules-that-never-load-vs-kit` (D2) measured no Codex gate in such a project.
 *
 * Where Codex reads user hooks (learn.chatgpt.com/docs/hooks, read 2026-12-04; developers.openai.com
 * /codex/hooks redirects there): `$CODEX_HOME/hooks.json`, or inline under `[hooks]` in
 * `$CODEX_HOME/config.toml`. "User and system hooks can still load in untrusted projects", and
 * "non-managed hooks must be reviewed and trusted before they run" (`/hooks`). kit writes the hook
 * and names that step; it never writes the trust (src/codex-hook-trust.ts says why).
 *
 * Why `config.toml` and not `hooks.json`: `kit check` tells kit's trusted gate from a foreign
 * trusted hook by reading the hook's source as TOML (`codex trusted hooks not kit's`), and the
 * project gate is TOML too. The same page says Codex warns at startup when one layer declares hooks
 * in both files; `kit memory install` writes `hooks.json`, so the output says so when it is there.
 *
 * gate-bash, gate-mcp (every MCP tool), and gate-egress with `--broker-gate`: Codex sends `apply_patch` with the patch text in
 * `tool_input.command`, which is not the file write `gate-env` reads. The matchers are the
 * project's: `^Bash$` and the MCP tools that start an agent for gate-bash, `^Bash$` for gate-egress
 * (src/agent-config-codex-egress.ts). A user-level gate-egress runs in every project, and denies
 * every network target it reads where no signed `[scope].egress` is verified.
 *
 * The text is appended, as for the project file, so the user's comments and order stay. The result
 * is parsed before anything is written: a config whose `hooks` cannot take an appended table (an
 * inline `hooks = { … }`) is refused and left as it was. The file as it was goes to `config.toml.bak`.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, posix } from "node:path";
import { parse as parseToml } from "smol-toml";
import { codexGateTomlBlock, kitGateInvocation, replaceTomlGateCommand } from "./agent-config.js";
import { codexHome } from "./agent-audit-user.js";
import { codexGateHooks, codexGateTrust, codexKitHooks } from "./codex-hook-trust.js";
import { withCodexMcpGate } from "./agent-config-mcp-gate.js";
import { withCodexEgressGate } from "./agent-config-codex-egress.js";
import { kitSubcommandInvocation } from "./kit-gate-command.js";
import { isOrchestrationMatcher, ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { sameDirectory } from "./claude-config-home.js";

export interface UserCodexGateResult {
  /** The config file as shown: `~/.codex/config.toml` or `$CODEX_HOME/config.toml`. */
  file: string;
  action: "created" | "updated" | "unchanged" | "skipped" | "failed";
  detail?: string;
  /** Steps a person takes before Codex runs the hook; empty once both hooks are trusted. */
  next?: string[];
  /** kit's gate-egress hook is in the file after the run. */
  egress?: boolean;
  /** Set when `CODEX_HOME` chose the directory instead of `~/.codex`. */
  configDir?: { variable: "CODEX_HOME"; dir: string };
}

/** What `installUserCodexGate` writes besides gate-bash. */
export interface UserCodexGateOptions {
  /** `--broker-gate`: also write kit's gate-egress hook. */
  egress?: boolean;
}

function textOf(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

const why = (err: unknown) => (err instanceof Error ? err.message : String(err));

/**
 * The config with kit's gates refreshed and any missing block appended; gate-egress is added only
 * when `egress` is set, and refreshed where it is already kit's. Pure.
 */
function withKitGates(existing: string, desired: string, egress: boolean): string {
  const withBash = withCodexMcpGate(withKitGate(existing, desired));
  const egressCommand = kitSubcommandInvocation("gate-egress");
  return egress
    ? withCodexEgressGate(withBash, egressCommand)
    : replaceTomlGateCommand(withBash, "gate-egress", egressCommand);
}

/** The config with kit's gate refreshed and any missing block appended. Pure. */
function withKitGate(existing: string, desired: string): string {
  const refreshed = replaceTomlGateCommand(existing, "gate-bash", desired);
  const hooks = codexGateHooks(refreshed);
  // A block with an older orchestration matcher stays as it is (still trusted) and the current one
  // is added beside it (src/orchestration-mcp-tools.ts, PRIOR_ORCHESTRATION_MCP_MATCHERS).
  const shell = hooks.some((h) => !isOrchestrationMatcher(h.matcher));
  const mcp = hooks.some((h) => h.matcher === ORCHESTRATION_MCP_MATCHER);
  return (
    refreshed +
    (shell ? "" : codexGateTomlBlock("^Bash$", desired)) +
    (mcp ? "" : codexGateTomlBlock(ORCHESTRATION_MCP_MATCHER, desired))
  );
}

/** What a person does before Codex runs the hook. Empty once every kit hook is trusted. */
function trustSteps(path: string, shown: string, text: string): string[] {
  const pending = codexGateTrust(path, text, text).filter((h) => h.trust !== "trusted");
  if (pending.length === 0) return [];
  const commands = [...new Set(pending.map((h) => `\`${h.command}\``))].join(" or ");
  return [
    `Codex runs a user hook only after you trust it: in Codex open /hooks (or answer the startup hook review) and trust the PreToolUse hook(s) in ${shown} whose command is exactly ${commands}. Trust no other hook as kit's gate; kit never writes the trust.`,
  ];
}

/** A note when `hooks.json` sits beside the config: Codex then warns about two hook formats. */
function twoFormatNote(dir: string, shown: string): string | undefined {
  if (!existsSync(join(dir, "hooks.json"))) return undefined;
  return `${posix.join(posix.dirname(shown), "hooks.json")} also declares hooks (kit memory writes it); Codex loads both and warns at startup`;
}

/** `configDir` when `CODEX_HOME` names a directory other than `~/.codex`. */
function movedHome(
  home: string,
  codex: { dir: string; shown: string },
): Pick<UserCodexGateResult, "configDir"> {
  const moved = codex.shown === "$CODEX_HOME" && !sameDirectory(codex.dir, join(home, ".codex"));
  return moved ? { configDir: { variable: "CODEX_HOME", dir: codex.dir } } : {};
}

/** Write kit's gate-bash hook into Codex's user config, merging into what is there. */
export async function installUserCodexGate(
  home: string = homedir(),
  env: Record<string, unknown> = process.env,
  opts: UserCodexGateOptions = {},
): Promise<UserCodexGateResult> {
  const codex = codexHome(home, env);
  const path = join(codex.dir, "config.toml");
  const file = posix.join(codex.shown, "config.toml");
  if (isReadOnlyMode()) return { file, action: "skipped", detail: "read-only mode" };
  const before = textOf(path);
  const existing = before ?? "";
  try {
    parseToml(existing);
  } catch (err) {
    const detail = `${path} is not valid TOML (${why(err)}); refusing to change it. Fix it, then re-run`;
    return { file, action: "failed", detail };
  }
  const next = withKitGates(existing, kitGateInvocation(), opts.egress === true);
  try {
    parseToml(next);
  } catch (err) {
    const detail = `kit's [[hooks.PreToolUse]] block cannot be appended to ${path} (${why(err)}); nothing written`;
    return { file, action: "failed", detail };
  }
  const note = twoFormatNote(codex.dir, file);
  const egress = codexKitHooks(next).some((h) => h.gate === "gate-egress");
  const base = {
    file,
    ...movedHome(home, codex),
    next: trustSteps(path, file, next),
    egress,
    ...(note ? { detail: note } : {}),
  };
  if (next === existing && before !== null) return { ...base, action: "unchanged" };
  try {
    mkdirSync(codex.dir, { recursive: true });
    if (before !== null) copyFileSync(path, `${path}.bak`);
    writeFileSync(path, next, "utf-8");
  } catch (err) {
    return { file, action: "failed", detail: why(err) };
  }
  return { ...base, action: before === null ? "created" : "updated" };
}

/** Lines that say what `installUserCodexGate` did, for the command to print. */
export function describeUserCodexGate(r: UserCodexGateResult): string[] {
  const lines = [`${r.file}: ${r.action}${r.detail ? ` (${r.detail})` : ""}`];
  if (r.configDir) {
    lines.push(
      `  written to ${r.configDir.dir} because ${r.configDir.variable} is set: Codex started with this environment reads its user config there, not from ~/.codex`,
    );
  }
  for (const step of r.next ?? []) lines.push(`  next: ${step}`);
  if (r.action !== "failed" && r.action !== "skipped") {
    lines.push("  gate-bash: Bash and the MCP tools that start an agent, in every project");
    lines.push("  gate-mcp: every MCP tool the model calls, in every project");
    lines.push(
      r.egress
        ? "  gate-egress: Bash, in every project; it denies every network target it reads where no signed [scope].egress is verified (Codex's WebSearch is hosted and cannot be hooked)"
        : "  gate-egress: not written (opt in with --broker-gate)",
    );
    lines.push("  gate-env: not written (Codex sends apply_patch as patch text, not a file write)");
  }
  return lines;
}
