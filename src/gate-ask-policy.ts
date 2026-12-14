/**
 * Project-configured `[policy].ask_commands` wiring for `kit gate-bash` (ADR-0010).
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
import { shellPipelines, shellWords, shellWordValue } from "./install-gate-words.js";

const KEY_SET = /^\s*ask_commands\s*=/m;
const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** Load `[policy].ask_commands` from `.kit.toml`. Returns `"config-error"` fail-closed on parse error. */
export async function loadAskCommands(dir: string): Promise<readonly string[] | "config-error"> {
  const path = join(dir, ".kit.toml");
  const text = await readFile(path, "utf8").catch(() => "");
  if (!KEY_SET.test(text)) return [];
  const { loadConfig } = await import("./config.js");
  try {
    const raw = (await loadConfig(path)).policy?.ask_commands ?? [];
    return raw.map((entry) => entry.trim()).filter(Boolean);
  } catch {
    return "config-error";
  }
}

function stageTokens(stage: string): string[] {
  const words = shellWords(stage);
  let start = 0;
  while (start < words.length && ENV_ASSIGN_RE.test(words[start]!)) start++;
  return words.slice(start).map((w) => shellWordValue(w).toLowerCase());
}

function tokensMatchPrefix(tokens: readonly string[], prefix: readonly string[]): boolean {
  if (prefix.length === 0 || tokens.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (tokens[i] !== prefix[i]) return false;
  }
  return true;
}

/** First configured `[policy].ask_commands` prefix matched by any pipeline stage, or null. Pure. */
export function matchAskCommand(command: string, patterns: readonly string[]): string | null {
  const parsed = patterns
    .map((raw) => ({ raw, tokens: raw.trim().toLowerCase().split(/\s+/).filter(Boolean) }))
    .filter((entry) => entry.tokens.length > 0);
  if (parsed.length === 0) return null;
  for (const stages of shellPipelines(command)) {
    for (const stage of stages) {
      const tokens = stageTokens(stage);
      const hit = parsed.find((p) => tokensMatchPrefix(tokens, p.tokens));
      if (hit) return hit.raw;
    }
  }
  return null;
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
  const patterns = await loadAskCommands(cwd);
  if (patterns === "config-error") {
    const reply = resolveGateAskReply({
      command: commands[0] ?? "",
      reason: "kit gate-bash: .kit.toml sets [policy].ask_commands but failed to parse",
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
  for (const command of commands) {
    const matched = matchAskCommand(command, patterns);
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
