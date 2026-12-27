/**
 * Project-configured `[policy].ask_commands` (ADR-0010) and `[policy].refuse_commands` for
 * `kit gate-bash`. A refusal is checked first, so a command in both lists is refused. A write to a
 * host in `[policy].admin_hosts` (gate-admin-hosts.ts) is asked the same way, and so is a preview
 * deploy, which needs no configuration: the first class kit asks about by itself (the owner,
 * 2026-12-26, as a trial). A project tightens that to a refusal with `refuse_commands`.
 *
 * Runs strictly AFTER all hard deny rules (`refuseTrail`, `gateSettingsCommandRefusal`,
 * `decideBashGate`), so configuration can only tighten `allow -> ask` and can never loosen a
 * `deny`. Every ask is emitted only through a supported interactive harness channel (Claude Code,
 * Copilot CLI, Antigravity), downgrades to fail-closed `deny` elsewhere, and writes a hashed
 * audit row to `.kit-audit.jsonl`.
 */
import { writeSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { adminHostWrite } from "./gate-admin-hosts.js";
import type { GateActor } from "./gate-actor.js";
import { resolveGateAskReply, supportsNativeAsk } from "./gate-ask.js";
import { PREVIEW, previewQuestion, previewReason } from "./install-gate-deploys.js";
import { matchesCommandRule, projectRefusal, type RefusalRule } from "./project-command-rules.js";

/** Here so that `kit gate-bash` reads one module for the question and what it is about. */
export { askFormat } from "./gate-ask.js";
export { notingPreviews } from "./install-gate-deploys.js";

const KEY_SET = /\b(?:ask_commands|refuse_commands|admin_hosts)\b/;

interface LoadedRules {
  adminHosts: readonly string[];
  ask: readonly string[];
  refuse: readonly RefusalRule[];
}

/** Load the project's command rules from `.kit.toml`. `"config-error"` fails closed on a parse error. */
async function loadCommandRules(dir: string): Promise<LoadedRules | "config-error"> {
  const path = join(dir, ".kit.toml");
  const text = await readFile(path, "utf8").catch(() => "");
  if (!KEY_SET.test(text)) return { adminHosts: [], ask: [], refuse: [] };
  const { loadConfig } = await import("./config.js");
  try {
    const policy = (await loadConfig(path)).policy ?? {};
    const { admin_hosts: adminHosts = [], ask_commands = [], refuse_commands = [] } = policy;
    const ask = ask_commands.map((e) => e.trim()).filter(Boolean);
    return { adminHosts, ask, refuse: refuse_commands };
  } catch {
    return "config-error";
  }
}

/** The `ask_commands` half of {@link loadCommandRules}. */
export async function loadAskCommands(dir: string): Promise<readonly string[] | "config-error"> {
  const rules = await loadCommandRules(dir);
  return rules === "config-error" ? rules : rules.ask;
}

/** First configured `[policy].ask_commands` entry the command runs, through any carrier, or null. Pure. */
export function matchAskCommand(command: string, patterns: readonly string[]): string | null {
  return patterns.find((pattern) => matchesCommandRule(command, pattern)) ?? null;
}

async function auditAskDecision(
  cwd: string,
  operation: "gate-ask" | "gate-ask-denied",
  metadata: Record<string, unknown>,
): Promise<void> {
  try {
    const { appendAuditEventDirect } = await import("./audit.js");
    await appendAuditEventDirect(
      { agent_id: "gate-bash", operation, environment: "local", success: false, metadata },
      { cwd },
    );
  } catch {
    // Audit write failure never turns a gate decision into an allow.
  }
}

function emitAskReply(reply: ReturnType<typeof resolveGateAskReply>): true {
  if (reply.stdout) writeSync(1, `${reply.stdout}\n`);
  if (reply.stderr) writeSync(2, `${reply.stderr}\n`);
  if (reply.exitCode === 2) process.exit(2);
  return true;
}

/** Refuse the first command one of the project's rules names, with the project's message. */
async function refuseByProjectRule(
  commands: readonly string[],
  rules: readonly RefusalRule[],
  call: { format: string; actor: GateActor; cwd: string },
): Promise<boolean> {
  const hit = commands
    .map((command) => ({ command, rule: projectRefusal(command, rules) }))
    .find((c) => c.rule);
  if (!hit?.rule) return false;
  const { command, rule } = hit;
  const reason = `kit gate-bash: BLOCKED by this project's rule "${rule.command}": ${rule.message}`;
  const reply = resolveGateAskReply({
    command,
    reason,
    format: call.format,
    baseOutcome: "deny",
  });
  await auditAskDecision(call.cwd, "gate-ask-denied", {
    command_hash: reply.commandHash,
    channel: null,
    matched_pattern: rule.command,
    reason: "project-rule",
    ...call.actor,
  });
  return emitAskReply(reply);
}

interface Ask {
  rule: string;
  reason: string;
  /** Nobody can be asked here, so the reason is the refusal's own. */
  refused?: boolean;
}

/**
 * A preview deploy: the question, or the refusal it always was where no person can be asked. A
 * cloud session counts as that until its ask is measured (ADR-0010, Consequences).
 */
function askAboutPreview(previews: readonly string[], format: string): Ask {
  const named = previews.join(", ");
  const refused = !supportsNativeAsk(format) || process.env.CLAUDE_CODE_REMOTE === "true";
  const reason = refused ? previewReason(named) : previewQuestion(named);
  return { rule: PREVIEW, reason, refused };
}

/** What a person is asked about `command`, and the rule that asks; null when no rule does. */
function askFor(command: string, rules: LoadedRules): Ask | null {
  const asked = matchAskCommand(command, rules.ask);
  if (asked) {
    return { rule: asked, reason: `command matches [policy].ask_commands ("${asked}")` };
  }
  const write = adminHostWrite(command, rules.adminHosts);
  if (!write) return null;
  const reason = `writes to an administrative web service this project names in [policy].admin_hosts (${write})`;
  return { rule: `admin_hosts: ${write}`, reason };
}

/**
 * Ask about `previews`, `[policy].ask_commands` and `[policy].admin_hosts`, after the hard deny rules.
 * Returns `false` when no rule matched; returns `true` (or exits 2) when an ask/deny was emitted.
 */
export async function maybeAskGateBash(
  commands: readonly string[],
  format: string,
  actor: GateActor,
  previews: readonly string[] = [],
  cwd = process.cwd(),
): Promise<boolean> {
  const rules = await loadCommandRules(cwd);
  if (rules === "config-error") {
    const reply = resolveGateAskReply({
      command: commands[0] ?? "",
      reason:
        "kit gate-bash: .kit.toml sets [policy].ask_commands, refuse_commands or admin_hosts but failed to parse",
      format,
      baseOutcome: "deny",
    });
    await auditAskDecision(cwd, "gate-ask-denied", {
      command_hash: reply.commandHash,
      channel: null,
      reason: "config-error",
      ...actor,
    });
    return emitAskReply(reply);
  }
  if (await refuseByProjectRule(commands, rules.refuse, { format, actor, cwd })) return true;
  const asks = commands.map((command) => ({ command, ask: askFor(command, rules) }));
  if (previews.length > 0) {
    asks.unshift({ command: commands.join("\n"), ask: askAboutPreview(previews, format) });
  }
  for (const { command, ask } of asks) {
    if (!ask) continue;
    const reply = resolveGateAskReply({
      command,
      reason: `kit gate-bash: ${ask.reason}`,
      format,
      baseOutcome: ask.refused ? "deny" : "ask",
    });
    await auditAskDecision(cwd, reply.outcome === "ask" ? "gate-ask" : "gate-ask-denied", {
      command_hash: reply.commandHash,
      channel: reply.channel,
      matched_pattern: ask.rule,
      ...actor,
    });
    return emitAskReply(reply);
  }
  return false;
}
