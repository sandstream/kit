/**
 * `kit agent-config --broker-gate` for Codex: kit's `gate-egress` as a PreToolUse hook in the
 * project `.codex/config.toml` (and, with `--user`, in `$CODEX_HOME/config.toml`, see
 * agent-config-user-codex.ts), beside the `gate-bash` hook kit already writes there.
 *
 * What Codex does with it (learn.chatgpt.com/docs/hooks, read 2026-12-05; the page carries no
 * date; openai/codex at 3ce8141ab3590a1afb0e5845e2e1e90647f36910):
 *   - Every shell call reaches PreToolUse as `tool_name: "Bash"` with the command at
 *     `tool_input.command`; unified exec (`exec_command`) is matched as `Bash` too
 *     (`codex-rs/core/src/tools/handlers/unified_exec/exec_command.rs:406-417`). So `^Bash$` selects
 *     every shell command, and gate-egress reads it as it reads Claude Code's (a string, or an argv
 *     list: install-gate-payload.ts).
 *   - "Multiple matching command hooks for the same event start concurrently", and the call is
 *     blocked when any of them blocks (`codex-rs/hooks/src/events/pre_tool_use.rs:128`). A second
 *     `[[hooks.PreToolUse]]` group on `^Bash$` is allowed and gates alongside gate-bash; nothing has
 *     to be chained into one entry. kit appends a group of its own, so gate-bash's groups keep their
 *     indexes and handlers, and so the trust hashes the user already gave them
 *     (src/codex-hook-trust.ts: the key is `<file>:<event>:<group>:<handler>`).
 *   - "Non-managed hooks must be reviewed and trusted before they run" (`/hooks`), and trust is
 *     recorded against the hook's hash. kit never writes that record; the result's `next` names the
 *     step. Until it is trusted, Codex skips the hook and shell commands reach any host.
 *   - Hosted tools such as `WebSearch` "don't use the local function-tool hook path": they cannot be
 *     hooked at all. Codex has no local fetch tool; an MCP fetch tool is matched by its MCP name and
 *     gate-egress does not read MCP arguments. Both are named in `UNGATED_FETCH_TOOLS`.
 *
 * Fail-closed as on Claude Code: with no verified `[scope].egress` the gate denies every network
 * target it reads in a command, which is why it is opt-in.
 */
import { existsSync, readFileSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import {
  codexGateTomlBlock,
  replaceTomlGateCommand,
  type HookInstallResult,
} from "./agent-config.js";
import { codexKitHooks } from "./codex-hook-trust.js";
import { isGateLookalike, kitSubcommandInvocation } from "./kit-gate-command.js";
import { ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";
import { isReadOnlyMode } from "./read-only-mode.js";

/** The matcher kit writes for Codex's gate-egress group: Codex's one shell tool name. */
const CODEX_EGRESS_MATCHER = "^Bash$";

/**
 * Does a Codex matcher select `tool`? Per the hooks page, `"*"`, `""` or no matcher match every
 * occurrence; anything else is a regular expression on the tool name. Pure.
 */
export function codexMatcherSelects(matcher: string | undefined, tool: string): boolean {
  if (matcher === undefined || matcher === "" || matcher === "*") return true;
  try {
    return new RegExp(matcher).test(tool);
  } catch {
    return false; // an invalid pattern selects nothing
  }
}

/** kit's gate-egress handlers in a Codex config's text that Codex runs for its Bash tool. Pure. */
function egressOnBash(configToml: string): boolean {
  return codexKitHooks(configToml).some(
    (h) => h.gate === "gate-egress" && codexMatcherSelects(h.matcher, "Bash"),
  );
}

/**
 * The config with kit's gate-egress command refreshed and, when no kit gate-egress hook selects
 * `Bash`, kit's group appended. A command that only mentions gate-egress is not kit's and is left
 * as it is. Pure.
 */
export function withCodexEgressGate(existing: string, desired: string): string {
  const refreshed = replaceTomlGateCommand(existing, "gate-egress", desired);
  return egressOnBash(refreshed)
    ? refreshed
    : refreshed + codexGateTomlBlock(CODEX_EGRESS_MATCHER, desired);
}

/** Handlers in a TOML text whose command mentions gate-egress but is not a line kit writes. */
function egressLookalikes(text: string): number {
  const lines = text.matchAll(/^[ \t]*command[ \t]*=[ \t]*(["'])(.*?)\1/gm);
  return [...lines].filter((m) => isGateLookalike(m[2], "gate-egress")).length;
}

/** The Codex trust steps still open for kit's hooks in `cwd`, gate-egress among them. */
async function trustSteps(cwd: string): Promise<string[]> {
  const { codexGateStatus, codexActivationSteps } = await import("./codex-hook-trust.js");
  const status = codexGateStatus(cwd, homedir(), process.env);
  return status ? codexActivationSteps(resolve(cwd), status) : [];
}

/** Write kit's gate-egress hook into the project's `.codex/config.toml`. Idempotent. */
export async function installBrokerGatesCodex(
  cwd: string = process.cwd(),
): Promise<HookInstallResult> {
  const file = ".codex/config.toml";
  const path = resolve(cwd, file);
  if (isReadOnlyMode()) return { file, action: "skipped", detail: "read-only mode" };
  if (!existsSync(resolve(cwd, ".codex")) && !existsSync(resolve(cwd, "AGENTS.md"))) {
    return { file, action: "skipped", detail: "no Codex project detected" };
  }
  let existing: string;
  let existed = false;
  try {
    existing = await readFile(path, "utf-8");
    existed = true;
  } catch {
    existing = "";
  }
  const next = withCodexEgressGate(existing, kitSubcommandInvocation("gate-egress"));
  try {
    parseToml(next);
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err);
    return { file, action: "failed", detail: `${file} does not parse (${why}); nothing written` };
  }
  const lookalikes = egressLookalikes(next);
  const flag =
    lookalikes > 0
      ? `; left ${lookalikes} gate-egress look-alike hook(s) untouched: not kit's, do not trust them`
      : "";
  if (next === existing) {
    return { file, action: "unchanged", detail: `gate-egress already wired${flag}` };
  }
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, next, "utf-8");
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
  const steps = await trustSteps(cwd);
  return {
    file,
    action: existed ? "updated" : "created",
    detail: `gate-egress${flag}`,
    ...(steps.length > 0 ? { next: steps } : {}),
  };
}

/**
 * Whether Codex's user config (`$CODEX_HOME/config.toml`, default `~/.codex/config.toml`) holds kit's
 * gate-egress on `Bash`: `kit agent-config --user --broker-gate` writes it, and Codex runs user hooks
 * in every project.
 */
function codexUserEgress(home: string, env: Record<string, unknown>): boolean {
  const set = typeof env.CODEX_HOME === "string" && env.CODEX_HOME.trim() !== "";
  const dir = set ? String(env.CODEX_HOME) : resolve(home, ".codex");
  try {
    return egressOnBash(readFileSync(resolve(dir, "config.toml"), "utf-8"));
  } catch {
    return false;
  }
}

/**
 * The `enforcement gate liveness` failure for Codex's egress gate, or null. Two holes: kit's
 * gate-egress group in `.codex/config.toml` no longer selects `Bash`; or Claude Code's egress gate
 * is wired (the operator opted in, in the project or at user level) and kit's Codex install gate is
 * there but no Codex egress gate is, neither in the project nor in Codex's user config. The second
 * is what a `--broker-gate` run before Codex was covered left behind.
 */
export function codexEgressLivenessDetail(
  cwd: string,
  claudeEgress: boolean,
  home: string = homedir(),
  env: Record<string, unknown> = process.env,
): string | null {
  let text: string;
  try {
    text = readFileSync(resolve(cwd, ".codex", "config.toml"), "utf-8");
  } catch {
    return null;
  }
  const hooks = codexKitHooks(text);
  const egress = hooks.filter((h) => h.gate === "gate-egress");
  const fix = "Run: kit agent-config --broker-gate";
  if (egress.length > 0 && !egressOnBash(text)) {
    const matchers = egress.map((h) => JSON.stringify(h.matcher ?? "")).join(", ");
    return `egress gate (gate-egress) matcher ${matchers} in .codex/config.toml does not select Codex's Bash tool, so Codex shell commands are not checked. ${fix}`;
  }
  const bashGate = hooks.some(
    (h) => h.gate === "gate-bash" && h.matcher !== ORCHESTRATION_MCP_MATCHER,
  );
  if (claudeEgress && bashGate && egress.length === 0 && !codexUserEgress(home, env)) {
    return `egress gate (gate-egress) is wired for Claude Code but not in .codex/config.toml, so Codex shell commands reach hosts outside the signed [scope].egress. ${fix}`;
  }
  return null;
}
