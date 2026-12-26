/**
 * ADR-0010 three-outcome gate primitive (`allow` | `ask` | `deny`).
 *
 * - Deterministic: decided purely by code and configuration (ADR-0001).
 * - Harness-only ask: kit never opens a TTY prompt or runs an approval server; it returns the
 *   harness's native `ask` envelope when the active harness supports one interactively
 *   (Claude Code, Copilot CLI, Antigravity).
 * - Ask never falls through to allow: anywhere no interactive human ask channel exists (Cline,
 *   Gemini, Codex until measured, Cursor, headless CI, or unknown format), `ask` downgrades to
 *   fail-closed `deny` with `"no person can be asked here"`.
 * - Tighten-only: project config can move `allow -> ask` or `ask -> deny`, never `deny -> ask`
 *   or `ask -> allow`.
 */
import { createHash } from "node:crypto";

type GateOutcome = "allow" | "ask" | "deny";
type AskHarnessChannel = "claude" | "copilot" | "antigravity";

interface GateAskReply {
  outcome: "ask" | "deny";
  channel: AskHarnessChannel | null;
  exitCode: 0 | 2;
  reason: string;
  commandHash: string;
  stdout?: string;
  stderr?: string;
}

const OUTCOME_RANK: Record<GateOutcome, number> = {
  allow: 0,
  ask: 1,
  deny: 2,
};

const HEADLESS_ENV_FLAGS = [
  "CI",
  "KIT_NON_INTERACTIVE",
  "CLAUDE_CODE_HEADLESS",
  "GITHUB_ACTIONS",
  "GITLAB_CI",
  "BUILDKITE",
  "CIRCLECI",
] as const;

function isTruthyEnv(value: string | undefined): boolean {
  if (!value) return false;
  const v = value.trim().toLowerCase();
  return v !== "" && v !== "0" && v !== "false" && v !== "no";
}

function isHeadlessEnv(env: NodeJS.ProcessEnv): boolean {
  return HEADLESS_ENV_FLAGS.some((key) => isTruthyEnv(env[key]));
}

/**
 * The format an ask is answered in. `--format` says it for the harnesses kit wires that way. Claude
 * Code, Codex, OpenCode and others all call the gate without it, and only Claude Code has the ask:
 * Codex "marks the hook run as failed, reports the error, and continues the tool call"
 * (developers.openai.com/codex/hooks, read 2026-12-26), and kit's OpenCode plugin reads only the
 * exit code. So a call is Claude Code's when it carries what Claude Code documents and Codex does
 * not; anything else is `unknown`, where an ask is a refusal. Pure.
 */
export function askFormat(
  format: string,
  payload: unknown,
  env: NodeJS.ProcessEnv = process.env,
): string {
  if (format !== "") return format;
  const call = (payload && typeof payload === "object" ? payload : {}) as Record<string, unknown>;
  const claude =
    call.hook_event_name === "PreToolUse" &&
    typeof call.permission_mode === "string" &&
    call.turn_id === undefined &&
    Boolean(env.CLAUDE_PROJECT_DIR);
  return claude ? "claude" : "unknown";
}

/**
 * Which native harness `ask` channel can reach a person for `format`, or `null` when no ask
 * channel exists (fail-closed to `deny` per ADR-0010). Pure.
 */
export function supportsNativeAsk(
  format: string,
  env: NodeJS.ProcessEnv = process.env,
): AskHarnessChannel | null {
  if (isHeadlessEnv(env)) return null;
  const normalized = format.trim().toLowerCase();
  if (normalized === "claude") return "claude";
  if (normalized === "copilot") return "copilot";
  if (normalized === "antigravity") return "antigravity";
  return null;
}

/**
 * Tighten-only outcome combiner (ADR-0010). Project configuration may tighten `allow -> ask` or
 * `ask -> deny`, and can NEVER loosen `deny -> ask` or `ask -> allow`. Pure.
 */
export function enforceTightenOnly(
  baseOutcome: GateOutcome,
  configuredOutcome?: GateOutcome,
): GateOutcome {
  if (!configuredOutcome) return baseOutcome;
  return OUTCOME_RANK[configuredOutcome] > OUTCOME_RANK[baseOutcome]
    ? configuredOutcome
    : baseOutcome;
}

/** Deterministic SHA-256 command digest recorded in audit logs (never logs raw command secrets). */
export function hashAskCommand(command: string): string {
  return `sha256:${createHash("sha256").update(command, "utf-8").digest("hex")}`;
}

function denyFallbackReply(
  reason: string,
  format: string,
  commandHash: string,
  asked = true,
): GateAskReply {
  const fullReason = asked ? `${reason} — no person can be asked here` : reason;
  const normalized = format.trim().toLowerCase();
  if (normalized === "cline") {
    return {
      outcome: "deny",
      channel: null,
      exitCode: 0,
      reason: fullReason,
      commandHash,
      stdout: JSON.stringify({ cancel: true, errorMessage: fullReason }),
    };
  }
  if (normalized === "antigravity" || normalized === "gemini") {
    return {
      outcome: "deny",
      channel: null,
      exitCode: normalized === "antigravity" ? 0 : 2,
      reason: fullReason,
      commandHash,
      stdout: JSON.stringify({ decision: "deny", reason: fullReason }),
      ...(normalized === "gemini" ? { stderr: fullReason } : {}),
    };
  }
  if (normalized === "copilot") {
    return {
      outcome: "deny",
      channel: null,
      exitCode: 2,
      reason: fullReason,
      commandHash,
      stdout: JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: fullReason }),
      stderr: fullReason,
    };
  }
  return {
    outcome: "deny",
    channel: null,
    exitCode: 2,
    reason: fullReason,
    commandHash,
    stderr: fullReason,
  };
}

/**
 * Resolve an `ask` decision into the exact harness reply or fail-closed `deny` fallback.
 * If `baseOutcome` is `"deny"` (or tightened to `"deny"`), NEVER emits `ask`. Pure.
 */
export function resolveGateAskReply(input: {
  command: string;
  reason: string;
  format: string;
  baseOutcome?: GateOutcome;
  configuredOutcome?: GateOutcome;
  env?: NodeJS.ProcessEnv;
}): GateAskReply {
  const commandHash = hashAskCommand(input.command);
  const effective = enforceTightenOnly(input.baseOutcome ?? "ask", input.configuredOutcome);
  if (effective === "deny") {
    // A plain refusal was never a question, so it does not say that nobody could be asked.
    return denyFallbackReply(input.reason, input.format, commandHash, false);
  }
  const channel = supportsNativeAsk(input.format, input.env);
  if (!channel) {
    return denyFallbackReply(input.reason, input.format, commandHash);
  }
  if (channel === "claude") {
    return {
      outcome: "ask",
      channel,
      exitCode: 0,
      reason: input.reason,
      commandHash,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "ask",
          permissionDecisionReason: input.reason,
        },
      }),
    };
  }
  if (channel === "copilot") {
    return {
      outcome: "ask",
      channel,
      exitCode: 0,
      reason: input.reason,
      commandHash,
      stdout: JSON.stringify({
        permissionDecision: "ask",
        permissionDecisionReason: input.reason,
      }),
    };
  }
  return {
    outcome: "ask",
    channel,
    exitCode: 0,
    reason: input.reason,
    commandHash,
    stdout: JSON.stringify({ decision: "ask", reason: input.reason }),
  };
}
