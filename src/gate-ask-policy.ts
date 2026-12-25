/**
 * Project-configured `[policy].ask_commands` (ADR-0010) and `[policy].refuse_commands` for
 * `kit gate-bash`. A refusal is checked first, so a command in both lists is refused.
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
import { resolveGateAskReply } from "./gate-ask.js";
import { matchesCommandRule, projectRefusal, type RefusalRule } from "./project-command-rules.js";

const KEY_SET = /\b(?:ask_commands|refuse_commands)\b/;

interface LoadedRules {
  ask: readonly string[];
  refuse: readonly RefusalRule[];
}

/** Load the project's command rules from `.kit.toml`. `"config-error"` fails closed on a parse error. */
async function loadCommandRules(dir: string): Promise<LoadedRules | "config-error"> {
  const path = join(dir, ".kit.toml");
  const text = await readFile(path, "utf8").catch(() => "");
  if (!KEY_SET.test(text)) return { ask: [], refuse: [] };
  const { loadConfig } = await import("./config.js");
  try {
    const { ask_commands = [], refuse_commands = [] } = (await loadConfig(path)).policy ?? {};
    return { ask: ask_commands.map((e) => e.trim()).filter(Boolean), refuse: refuse_commands };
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
  call: { format: string; sessionId: string | undefined; cwd: string },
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
    ...(call.sessionId ? { session_id: call.sessionId } : {}),
  });
  return emitAskReply(reply);
}

/**
 * Evaluate `[policy].ask_commands` after hard deny rules have passed.
 * Returns `false` when no rule matched; returns `true` (or exits 2) when an ask/deny was emitted.
 */
export async function maybeAskGateBash(
  commands: readonly string[],
  format: string,
  sessionId: string | undefined,
  cwd = process.cwd(),
): Promise<boolean> {
  const rules = await loadCommandRules(cwd);
  if (rules === "config-error") {
    const reply = resolveGateAskReply({
      command: commands[0] ?? "",
      reason:
        "kit gate-bash: .kit.toml sets [policy].ask_commands or refuse_commands but failed to parse",
      format,
      baseOutcome: "deny",
    });
    await auditAskDecision(cwd, "gate-ask-denied", {
      command_hash: reply.commandHash,
      channel: null,
      reason: "config-error",
      ...(sessionId ? { session_id: sessionId } : {}),
    });
    return emitAskReply(reply);
  }
  if (await refuseByProjectRule(commands, rules.refuse, { format, sessionId, cwd })) return true;
  for (const command of commands) {
    const matched = matchAskCommand(command, rules.ask);
    if (!matched) continue;
    const reply = resolveGateAskReply({
      command,
      reason: `kit gate-bash: command matches [policy].ask_commands ("${matched}")`,
      format,
      baseOutcome: "allow",
      configuredOutcome: "ask",
    });
    await auditAskDecision(cwd, reply.outcome === "ask" ? "gate-ask" : "gate-ask-denied", {
      command_hash: reply.commandHash,
      channel: reply.channel,
      matched_pattern: matched,
      ...(sessionId ? { session_id: sessionId } : {}),
    });
    return emitAskReply(reply);
  }
  return false;
}
