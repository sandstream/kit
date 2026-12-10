/**
 * kit's install gate (`kit gate-bash`) for GitHub Copilot CLI: a `preToolUse` command hook in
 * `.github/hooks/kit-install-gate.json`, a file kit owns, so a repository's other hook files are
 * never rewritten.
 *
 * The contract, from docs.github.com/en/copilot/reference/hooks-configuration (read 2026-12-10):
 * - repository hooks are `.github/hooks/*.json`, `version: 1`, a `hooks` object keyed by event;
 * - a command entry has `type: "command"`, `bash` (Unix), `powershell` (Windows), `timeoutSec`
 *   (default 30), and an optional `matcher` regex matched in full against `toolName`;
 * - the shell tools are `bash` and `powershell`; the payload carries `toolName` and `toolArgs`;
 * - "exit `2` is treated as a deny" for `preToolUse`, with any stdout JSON merged into it;
 *   `permissionDecisionReason` is the reason shown to the agent;
 * - a non-zero exit other than 2 also denies ("hook errored"): a crashed gate fails closed;
 * - **"Timeouts are fail-open for every event, including `preToolUse`"**: a gate that runs past
 *   `timeoutSec` lets the call through to Copilot's normal permission flow. No setting changes
 *   that, so kit raises `timeoutSec` and says so; it cannot close the gap.
 *
 * Copilot CLI also reads `.claude/settings.json`, so in a repository with kit's Claude Code gate
 * the shell call may be gated twice (reasoning from the docs, not measured). Both verdicts are
 * the same gate's.
 */
import { existsSync, readFileSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { isGateLookalike, isKitGateCommand, kitGateInvocation } from "./kit-gate-command.js";
import type { HookInstallResult } from "./agent-gate-installers.js";

/** The hook file kit owns, relative to the project root. */
export const COPILOT_HOOK_FILE = join(".github", "hooks", "kit-install-gate.json");

/** Copilot CLI's shell tools; the matcher is compiled as `^(?:…)$`, so nothing else fires it. */
export const COPILOT_SHELL_MATCHER = "bash|powershell";

/**
 * Seconds Copilot waits for the gate. Its default is 30, and a timeout fails open, so kit allows
 * the longest a triage of a fresh package normally takes. A gate past this still fails open.
 */
export const COPILOT_GATE_TIMEOUT_SEC = 120;

/** The limit, in the words `kit agent-config` and `kit check` print. */
export const COPILOT_FAIL_OPEN_NOTE =
  `Copilot CLI lets a tool call through when a hook times out (timeouts are fail-open, even for ` +
  `preToolUse); kit's gate waits up to ${COPILOT_GATE_TIMEOUT_SEC}s there, and a slower gate run is not a deny`;

interface CopilotHook {
  type?: unknown;
  matcher?: unknown;
  bash?: unknown;
  powershell?: unknown;
  command?: unknown;
  timeoutSec?: unknown;
}

function desiredHook(): CopilotHook {
  const command = `${kitGateInvocation()} --format copilot`;
  return {
    type: "command",
    matcher: COPILOT_SHELL_MATCHER,
    bash: command,
    // A quoted path is a string expression in PowerShell; `&` runs it.
    powershell: `& ${command}`,
    timeoutSec: COPILOT_GATE_TIMEOUT_SEC,
  };
}

/** A Copilot project: a `.github/hooks` folder, or Copilot's repository instructions. */
export function copilotProjectDetected(cwd: string): boolean {
  return (
    existsSync(resolve(cwd, ".github", "hooks")) ||
    existsSync(resolve(cwd, ".github", "copilot-instructions.md"))
  );
}

function parse(raw: string | null): Record<string, unknown> {
  try {
    const v: unknown = raw === null ? {} : JSON.parse(raw);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** Wire gate-bash for Copilot CLI. Idempotent; other entries in kit's file are kept. */
export async function installInstallGateCopilot(
  cwd: string = process.cwd(),
): Promise<HookInstallResult> {
  const file = COPILOT_HOOK_FILE;
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) return { file, action: "skipped", detail: "read-only mode" };
  if (!copilotProjectDetected(cwd)) {
    return { file, action: "skipped", detail: "no Copilot project detected" };
  }
  const path = resolve(cwd, file);
  const raw: string | null = await readFile(path, "utf-8").catch(() => null);
  const doc = parse(raw);
  doc.version = 1;
  const hooks = (
    doc.hooks && typeof doc.hooks === "object" && !Array.isArray(doc.hooks) ? doc.hooks : {}
  ) as Record<string, unknown>;
  doc.hooks = hooks;
  const pre = (Array.isArray(hooks.preToolUse) ? hooks.preToolUse : []) as CopilotHook[];
  // kit's entries are those whose `bash` is exactly a command kit writes; they are replaced.
  const others = pre.filter((h) => !isKitGateCommand(h?.bash));
  const lookalikes = pre.filter((h) => isGateLookalike(h?.bash) || isGateLookalike(h?.command));
  hooks.preToolUse = [...others, desiredHook()];
  if (raw !== null && JSON.stringify(parse(raw)) === JSON.stringify(doc)) {
    return {
      file,
      action: "unchanged",
      detail: `install-gate already wired; ${COPILOT_FAIL_OPEN_NOTE}`,
    };
  }
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(doc, null, 2) + "\n", "utf-8");
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
  const flag =
    lookalikes.length > 0
      ? `left ${lookalikes.length} gate-bash look-alike hook(s) untouched: not kit's; `
      : "";
  return {
    file,
    action: raw === null ? "created" : "updated",
    detail: `${flag}${COPILOT_FAIL_OPEN_NOTE}`,
  };
}

/**
 * The liveness note for `kit check`: when kit's Copilot entry is in the repository, the
 * fail-open timeout is named; otherwise null.
 */
export function copilotGateLivenessNote(cwd: string): string | null {
  let raw: string;
  try {
    raw = readFileSync(resolve(cwd, COPILOT_HOOK_FILE), "utf-8");
  } catch {
    return null;
  }
  const hooks = parse(raw).hooks as { preToolUse?: unknown } | undefined;
  const pre = Array.isArray(hooks?.preToolUse) ? (hooks.preToolUse as CopilotHook[]) : [];
  if (
    !pre.some((h) => typeof h?.bash === "string" && / gate-bash --format copilot$/.test(h.bash))
  ) {
    return null;
  }
  return `Copilot CLI gate in ${COPILOT_HOOK_FILE}: ${COPILOT_FAIL_OPEN_NOTE}`;
}
