/**
 * PreToolUse hook gates, extracted from cli.ts (5.0-alpha god-module split).
 * `kit gate-bash` blocks un-triaged package installs; `kit gate-env` blocks
 * plaintext secrets written to a real `.env*`. Deny is exit 2. The pure decisions
 * live in install-gate.ts / env-write-gate.ts.
 */
import { gateActor } from "../gate-actor.js";
import { recordGatePassed } from "../gate-passed-record.js";
import { allowReply } from "../gate-notice.js";
import { normalizeHookEnvelope } from "../hook-envelope.js";
import { writeSync } from "node:fs";
import type { BashGateVerdict } from "../install-gate.js";
import { withNextStep, type RefusalClass } from "../install-gate-next-step.js";

/**
 * `kit gate-bash` — PreToolUse install-gate handler. Reads a coding agent's
 * pending-tool-call JSON on stdin ({ tool_name, tool_input: { command } }), and
 * if it is a Bash command that adds an un-triaged package, BLOCKS it by exiting 2
 * (the deny signal for Claude Code / Codex / Amazon Q PreToolUse hooks; exit 1
 * would be a non-blocking error). Allow → exit 0. This is what makes
 * "installs nothing untriaged" hold even in agent auto-mode. Wire it with
 * `kit agent-config --install-gate`. Pure decision lives in install-gate.ts.
 */
export async function cmdGateBash(): Promise<boolean> {
  let raw: string;
  try {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    raw = Buffer.concat(chunks).toString("utf8");
  } catch {
    return stdoutAllow(); // no stdin / read error → do not block
  }
  let payload: {
    tool_name?: string;
    tool_input?: { command?: unknown };
    command?: unknown;
    preToolUse?: { toolName?: string; parameters?: { command?: unknown } };
  };
  try {
    // An empty body reads as `{}`, which emptyPayloadReason refuses below.
    payload = raw ? (normalizeHookEnvelope(JSON.parse(raw)) as typeof payload) : {};
  } catch {
    // Not JSON: no harness kit wires sends that, so it is an unrecognised payload, refused and
    // audited below (unreadableCommandReason → install-gate-payload-shape.ts), not allowed.
    payload = raw as unknown as typeof payload;
  }
  // Agent-agnostic command extraction (Claude/Codex/Amazon Q/Gemini tool_input.command,
  // Cursor top-level command, Cline run_commands `commands`) — shared pure helper. Cline sends
  // several commands in one call, and each one must pass.
  // An MCP tool that starts or steers another agent, or a read tool on a credential file: no shell
  // command, but the same refusals (src/orchestration-mcp-tools.ts, src/install-gate-read-tools.ts).
  const { toolCallRefusal } = await import("../install-gate-read-tools.js");
  const early = toolCallRefusal(payload);
  if (early) {
    const said = withNextStep(early.reason, early.refusal, "\n");
    const reason = `kit install-gate: BLOCKED: ${said}`;
    await auditGateDeny("gate-bash", early.reason, payload);
    if (stdoutDeny(reason)) return true;
    writeSync(2, `${reason}\n`);
    process.exit(2); // PreToolUse deny
  }
  const { extractCommandsFromHookPayload, runnerTools } = await import("../install-gate.js");
  const { unreadableCommandReason } = await import("../install-gate-payload.js");
  const { emptyPayloadReason } = await import("../install-gate-payload-shape.js");
  const unreadable = emptyPayloadReason(payload) ?? unreadableCommandReason(payload);
  if (unreadable) {
    const reason = `kit install-gate: ${withNextStep(unreadable, "unreadable tool call", ". ")}`;
    await auditGateDeny("gate-bash", reason, payload);
    if (stdoutDeny(reason)) return true;
    writeSync(2, `${reason}\n`);
    process.exit(2); // PreToolUse deny
  }
  const commands = extractCommandsFromHookPayload(payload);
  const { recordTranscriptReads } = await import("../gate-transcript-reads.js");
  await recordTranscriptReads(payload, commands);
  if (commands.length === 0) return stdoutAllow(); // no shell command in this tool call
  const passed = await gateEachCommand(commands, payload);
  if (passed === true) return true;
  const { agentRateRefusal } = await import("../agent-start-rate.js");
  const tooMany = await agentRateRefusal(payload, commands);
  if (tooMany) {
    await auditGateDeny("gate-bash", tooMany, payload);
    return await gateDeny("limits-gate", tooMany);
  }
  await recordGatePassed("gate-bash", payload, { commands });
  const { checked, notes, notices } = passed;
  const { writePassWarnings } = await import("../triage-warnings.js");
  // Low-signal warnings fold into one line per kind unless a person asks for every line.
  const fold = process.env.KIT_GATE_VERBOSE !== "1";
  await writePassWarnings("kit install-gate", checked, fold, runnerTools(commands));
  return stdoutAllow(notes, notices);
}

/**
 * Refuse a tool call that would change kit's own trail (trail-guard.ts). Returns false when there
 * is nothing to refuse; otherwise audits the deny and blocks (stdout JSON or exit 2).
 */
async function refuseTrail(
  gate: string,
  found: string | null,
  payload: unknown,
  refusal: RefusalClass | "says its own next step" = "changes kit's trail",
): Promise<boolean> {
  if (!found) return false;
  // Both classes ask for the person ("run it yourself"), so this adds nothing today; it keeps the
  // choice in `install-gate-next-step` with every other refusal.
  const reason = refusal === "says its own next step" ? found : withNextStep(found, refusal, ". ");
  await auditGateDeny(gate, `trail-guard: ${reason}`, payload);
  const message = `kit trail-guard: ${reason}. If this is intended, run it yourself (in Claude Code, prefix it with !).`;
  if (stdoutDeny(message)) return true;
  writeSync(
    2,
    `kit trail-guard: BLOCKED: ${reason}\nIf this is intended, run it yourself (in Claude Code, prefix it with !).\n`,
  );
  process.exit(2); // PreToolUse deny
}

/**
 * A deny on stdout for the harnesses whose contract is stdout JSON. Cline (`{cancel: true}`) and
 * Antigravity (`{decision: "deny"}`) require exit 0, so it returns true: Antigravity fails open on
 * any non-zero exit from a workspace `hooks.json` hook (Antigravity `hooks.md`, Error Handling).
 * Gemini CLI (JSON decides, exit code ignored) and Copilot CLI (`permissionDecision: "deny"`, merged
 * into the exit-2 deny) return false, so the caller still writes stderr and exits 2. Synchronous.
 */
function stdoutDeny(message: string): boolean {
  const format = gateFormat();
  if (format === "cline") {
    console.log(JSON.stringify({ cancel: true, errorMessage: message }));
    return true;
  }
  if (format === "antigravity" || format === "gemini") {
    writeSync(1, `${JSON.stringify({ decision: "deny", reason: message })}\n`);
    return format === "antigravity";
  }
  // Copilot CLI merges stdout JSON into the exit-2 deny; the reason is what the agent sees.
  const copilot = { permissionDecision: "deny", permissionDecisionReason: message };
  if (format === "copilot") writeSync(1, `${JSON.stringify(copilot)}\n`);
  return false;
}

/**
 * Allow. `notes` (what runs untriaged) and `notices` (what kit could not read in a script) go to
 * stderr; a notice also goes to the agent where the harness has a channel for it (gate-notice.ts).
 */
function stdoutAllow(notes: readonly string[] = [], notices: readonly string[] = []): boolean {
  for (const note of notes) process.stderr.write(`kit install-gate: note: ${note}\n`);
  for (const notice of notices) process.stderr.write(`kit install-gate: notice: ${notice}\n`);
  const reply = allowReply(gateFormat(), notices.join("\n"));
  if (reply) console.log(JSON.stringify(reply));
  return true;
}

/** The env-write-gate: block a Write/Edit that puts a plaintext secret into a real `.env*` file. */
export async function cmdGateEnv(): Promise<boolean> {
  const payload = await readHookPayload(true);
  if (payload === null) return true; // no stdin or empty body → allow
  if (typeof payload === "string") return await denyMalformed("gate-env", "env-gate");
  const { extractWriteFromHookPayload, decideEnvWriteGate } = await import("../env-write-gate.js");
  const write = extractWriteFromHookPayload(payload);
  if (!write) return true; // not a file write → allow
  const { trailWriteRefusal } = await import("../trail-guard.js");
  const { homedir } = await import("node:os");
  const trail = trailWriteRefusal(write.filePath, process.cwd(), homedir());
  if (await refuseTrail("gate-env", trail, payload)) return true;
  const { activeEnvWriteRefusal, hookWriteRefusal } = await import("../gate-self-protect.js");
  const env = activeEnvWriteRefusal(write.filePath);
  if (await refuseTrail("gate-env", env, payload, "switches to production")) return true;
  const hook = hookWriteRefusal(write.filePath, write.text, process.cwd());
  if (await refuseTrail("gate-env", hook, payload, "git hook bypass")) return true;
  const { approvalWriteRefusal } = await import("../gate-self-edit-approvals.js");
  const approval = approvalWriteRefusal(write.filePath, process.cwd());
  if (await refuseTrail("gate-env", approval, payload, "changes who must approve")) return true;
  const { gateSettingsWriteRefusal } = await import("../gate-self-edit.js");
  const selfEdit = gateSettingsWriteRefusal(payload, process.cwd(), homedir());
  if (await refuseTrail("gate-env", selfEdit, payload, "changes the gate's own wiring"))
    return true;
  const { invisibleRuleWriteRefusal } = await import("../instruction-invisible.js");
  const invisible = invisibleRuleWriteRefusal(write.filePath, write.text, process.cwd());
  if (await refuseTrail("gate-env", invisible, payload, "says its own next step")) return true;
  const verdict = decideEnvWriteGate(write.filePath, write.text);
  if (verdict.block) {
    await auditGateDeny("gate-env", verdict.reason ?? "secret write", payload);
    if (gateFormat() === "cline") {
      const errorMessage = `kit env-gate: ${verdict.reason} — resolve secrets with \`kit secrets\` (vault-backed) instead of plaintext .env`;
      console.log(JSON.stringify({ cancel: true, errorMessage }));
      return true;
    }
    writeSync(
      2,
      `kit env-gate: BLOCKED: ${verdict.reason}\nNever write secrets to .env* in plaintext. Resolve them with \`kit secrets\` (vault-backed), or use a placeholder in .env.example.\n`,
    );
    process.exit(2); // PreToolUse deny
  }
  return true;
}

/**
 * Shared stdin reader for the exec-broker gates: the pending-tool-call JSON, or `null` when
 * the envelope is unreadable/unparseable. The envelope comes from the agent HARNESS (not the
 * model), so an unparseable one is a harness/config problem — fail-open like gate-env (never
 * break the agent on garbage), while the scope decisions themselves stay fail-closed. `keepText`
 * (gate-egress): a body that is not JSON, or JSON `null`, comes back as its text, which
 * unreadableCommandReason denies as gate-bash does; an empty body is still `null`.
 */
async function readHookPayload(keepText = false): Promise<unknown | null> {
  let raw: string;
  try {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
    raw = Buffer.concat(chunks).toString("utf8");
  } catch {
    return null;
  }
  try {
    const parsed = raw ? normalizeHookEnvelope(JSON.parse(raw)) : null;
    return parsed === null && keepText && raw ? raw : parsed;
  } catch {
    return keepText ? raw : null;
  }
}

/** Deny helper for the broker gates: Cline stdout-JSON contract or exit-2 PreToolUse deny. */
async function gateDeny(label: string, message: string): Promise<boolean> {
  if (stdoutDeny(`kit ${label}: ${message}`)) return true;
  writeSync(2, `kit ${label}: BLOCKED — ${message}\n`);
  process.exit(2); // PreToolUse deny
}

async function denyMalformed(gate: string, label: string): Promise<boolean> {
  const why = "malformed hook payload (not valid JSON) — denied (fail-closed)";
  await auditGateDeny(gate, why);
  return await gateDeny(label, why);
}

/**
 * `kit panic --stop` (stop-switch.ts): while `~/.kit/stop` exists, every gate refuses every tool
 * call before deciding anything else. Returns true when it refused (Cline: stdout JSON).
 */
async function stopInEffect(label: string): Promise<boolean> {
  const { readStop } = await import("../stop-switch.js");
  const { homedir } = await import("node:os");
  const stop = readStop(homedir());
  if (!stop) return false;
  const reason = `kit panic --stop is in effect since ${stop.since} (${stop.reason}): every gated tool call is refused. A person runs \`kit panic --resume\` to lift it.`;
  await auditGateDeny(label, reason);
  if (stdoutDeny(`kit ${label}: ${reason}`)) return true;
  writeSync(2, `kit ${label}: BLOCKED — ${reason}\n`);
  process.exit(2); // PreToolUse deny
}

/**
 * Run a PreToolUse gate FAIL-CLOSED: any unexpected error from the handler DENIES (exit 2 —
 * the block signal) instead of propagating to the CLI's generic error path, which sets exit 1.
 * Exit 1 is a NON-BLOCKING error per the PreToolUse contract, i.e. the tool call would proceed —
 * so an internal fault (e.g. `process.cwd()` throwing ENOENT because the cwd was removed
 * mid-run) would silently ALLOW the very operation the gate exists to mediate. A security gate
 * must fail closed: on any fault, block. Cline and Antigravity get their stdout-JSON deny instead
 * of exit 2 (see denyGateFault). Returns the handler's boolean when it does not throw.
 */
export async function runGateFailClosed(
  label: string,
  handler: () => boolean | Promise<boolean>,
  io: GateDenyIo = GATE_DENY_IO,
): Promise<boolean> {
  try {
    if (await stopInEffect(label)) return true;
    return await handler();
  } catch (err) {
    return denyGateFault(label, err, io);
  }
}

/** What the fault deny writes with. Injectable so a test can make each writer fail. */
export interface GateDenyIo {
  /** The stdout-JSON deny for Cline / Antigravity; false when the harness reads exit 2. */
  stdoutDeny: (message: string) => boolean;
  writeStderr: (text: string) => void;
  exit: (code: number) => never;
}

// Everything here is loaded with this module: `writeSync` is a static import and `process` is
// always present. A deny that first has to load a module fails exactly when module loading is
// the fault (kit-research#233 E3: every payload exited 1, i.e. allowed, in a V8-snapshot build).
const GATE_DENY_IO: GateDenyIo = {
  stdoutDeny,
  writeStderr: (text) => writeSync(2, text),
  exit: (code) => process.exit(code),
};

/** The fault's message, or a fixed text when even reading it throws. */
function faultMessage(err: unknown): string {
  try {
    return err instanceof Error ? err.message : String(err);
  } catch {
    return "unprintable error";
  }
}

/**
 * DENY after an internal gate fault, whatever else fails. The stdout-JSON harnesses get their
 * `{cancel}` / `{decision: "deny"}` and the handler returns false; every other harness gets the
 * reason on stderr and exit 2, the only PreToolUse exit code that blocks (exit 1 is a
 * non-blocking error: the tool call would run). If writing the deny throws, a fixed line goes to
 * `process.stderr` and the exit is still 2.
 */
export function denyGateFault(label: string, err: unknown, io: GateDenyIo = GATE_DENY_IO): false {
  try {
    const reason = `gate error (fail-closed): ${faultMessage(err)}`;
    if (io.stdoutDeny(`kit ${label}: ${reason}`)) return false;
    io.writeStderr(`kit ${label}: BLOCKED — ${reason}\n`);
  } catch {
    try {
      process.stderr.write(`kit ${label}: BLOCKED — gate error (fail-closed)\n`);
    } catch {
      /* nothing left to write with; the exit code below still denies */
    }
  }
  return io.exit(2); // PreToolUse deny — never let an internal fault fail open
}

/**
 * Best-effort audit of a gate deny (design §3.3: every deny leaves an audit entry), for every
 * PreToolUse gate, with or without a .kit.toml.
 * Wrapped: a missing/unreadable .kit.toml or audit backend must never change the verdict —
 * the deny already happened, and deny is the safe outcome.
 */
async function auditGateDeny(gate: string, reason: string, payload?: unknown): Promise<void> {
  const sessionId = sessionIdOf(payload);
  if (sessionId) {
    const { homedir } = await import("node:os");
    const { recordSessionDeny, toolCallKey } = await import("../session-limits.js");
    recordSessionDeny(homedir(), sessionId, toolCallKey(payload));
  }
  try {
    const { loadConfig } = await import("../config.js");
    const { mergeGovernanceConfigAsync } = await import("../governance.js");
    const { logAuditEvent } = await import("../audit.js");
    const { resolve } = await import("node:path");
    // No .kit.toml is not "no audit": a deny in an unconfigured repo is recorded with defaults.
    const cfg = await loadConfig(resolve(process.cwd(), ".kit.toml")).catch((err: unknown) => {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw err;
    });
    const gov = await mergeGovernanceConfigAsync(cfg?.governance);
    // The session_id join key lets `kit skill test --runtime` attribute this deny to the
    // skill run that was active when it fired (negative-control HELD evidence) — session-bounded,
    // not a global timestamp guess. Omitted from metadata when the harness gave no session.
    // A subagent's deny also names the agent (gate-actor.ts).
    const metadata = { phase: "pretooluse-deny", ...gateActor(payload) };
    await logAuditEvent(gov, {
      operation: gate,
      environment: gov.environment,
      success: false,
      error: reason,
      metadata,
    });
  } catch {
    /* best-effort — see above */
  }
}

/** The harness-supplied `session_id` of a PreToolUse payload; "" when absent. */
const sessionIdOf = (payload: unknown): string => gateActor(payload).session_id ?? "";
const PERSON_SIGNS = "ask the person to sign it in their own terminal (`kit profile sign`).";

/**
 * Under a verified scope, add the hosts git would contact for `git push|fetch|pull|ls-remote|
 * clone|remote update` (remote names resolved via `git remote get-url`). A remote git cannot
 * resolve becomes an "unknown host" denial. Returns the extra denials.
 */
async function gitEgressTargets(command: string, hosts: string[]): Promise<string[]> {
  const { resolveGitTargets } = await import("../broker/git-remote-hosts.js");
  const git = await resolveGitTargets(command, process.cwd());
  for (const h of git.hosts) if (!hosts.includes(h)) hosts.push(h);
  return git.unresolved.map((name) => `unknown host (unresolvable git remote "${name}")`);
}

/**
 * The WebFetch half of `kit gate-egress`: the host of `tool_input.url` must be inside the signed
 * `[scope].egress`; an unreadable URL or no verified scope denies (src/broker/fetch-tool.ts).
 */
async function gateFetchEgress(payload: unknown, url: unknown): Promise<boolean> {
  const { fetchEgressDenial } = await import("../broker/fetch-tool.js");
  const { profileBrokerPolicy } = await import("../exec-broker/profile-policy.js");
  const { policy } = await profileBrokerPolicy(process.cwd());
  const why = fetchEgressDenial(url, policy ? policy.egress.allow : null);
  const host = () => new URL(String(url)).hostname;
  if (why === null) return recordGatePassed("gate-egress", payload, { hosts: [host()] });
  await auditGateDeny("gate-egress", why, payload);
  return await gateDeny(
    "egress-gate",
    `${why}\nDeclare the host in .kit-profile.toml [scope].egress and ${PERSON_SIGNS}`,
  );
}

/**
 * `kit gate-egress` — PreToolUse egress-gate (exec-broker, Pillar 3). Reads the pending tool
 * call on stdin; if it is a Bash command with explicit http(s) network targets, they must all
 * be inside the SIGNED [scope].egress (via the signed profile policy — fail-closed: a wired gate
 * with no verified scope grants nothing). Off-scope → exit 2 + audit. Under a verified scope,
 * git network commands are resolved to their remote's host too (broker/git-remote-hosts.ts).
 * So are the host targets of bare-host network tools (`nc`, `ping`, `nmap`, `ssh`, …; see
 * broker/bare-hosts.ts), denied like a URL with no verified scope. A Claude Code WebFetch call is
 * checked on its `url` (gateFetchEgress). The command is read as gate-bash reads it: a string or an
 * argv list (Codex, Claude Code, install-gate-payload.ts). One it cannot read in full (a list with
 * an item that is not a string, a command that is not text, a shell call with no command) is denied:
 * the hosts in the part it could not read would otherwise pass unchecked, and so is a body that is
 * not JSON. Other commands pass.
 */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const TUNNEL_OR_PROXY =
  /(?:^|[\s;&|(`])(?:ngrok|cloudflared|socat|localtunnel|lt|bore|chisel|frpc)\b|\bssh\b[^;&|\n]*\s-[LRD]/i;

/** Filter out loopback hosts unless the command also starts a tunnel or proxy. */
function nonLoopbackTargets(hosts: string[], command: string): string[] {
  if (TUNNEL_OR_PROXY.test(command)) return hosts;
  return hosts.filter((h) => !LOOPBACK_HOSTS.has(h.toLowerCase()));
}

export async function cmdGateEgress(): Promise<boolean> {
  const payload = await readHookPayload(true);
  if (payload === null) return true; // no stdin or an empty body → never break the agent
  const { fetchToolCall } = await import("../broker/fetch-tool.js");
  const fetchCall = fetchToolCall(payload);
  if (fetchCall) return await gateFetchEgress(payload, fetchCall.url);
  const { unreadableCommandReason } = await import("../install-gate-payload.js");
  const unreadable = unreadableCommandReason(payload);
  if (unreadable) {
    await auditGateDeny("gate-egress", unreadable, payload);
    return await gateDeny("egress-gate", unreadable);
  }
  const { extractCommandFromHookPayload } = await import("../install-gate.js");
  const command = extractCommandFromHookPayload(payload);
  if (!command) return true; // not a shell command → allow
  const { gateTargets } = await import("../broker/extract.js");
  const { findGitNetworkCommands } = await import("../broker/git-remote-hosts.js");
  const hosts = nonLoopbackTargets(gateTargets(command), command);
  const hasGit = findGitNetworkCommands(command, process.cwd()).length > 0;
  if (hosts.length === 0 && !hasGit) return true; // no network target → allow

  // Canonical exec-broker: the signed profile scope → BrokerPolicy, egress checked with the
  // shared decisions.checkEgress. A wired gate with no VERIFIED scope grants nothing (policy null).
  const { profileBrokerPolicy } = await import("../exec-broker/profile-policy.js");
  const { checkEgress } = await import("../exec-broker/decisions.js");
  const { policy } = await profileBrokerPolicy(process.cwd());
  let denied: string[];
  let why: string;
  if (!policy) {
    if (hosts.length === 0) {
      const unknown = await gitEgressTargets(command, hosts);
      denied = hosts.length > 0 ? hosts : unknown.length > 0 ? unknown : ["git remote"];
    } else {
      denied = hosts;
    }
    why = `network egress to ${denied.join(", ")} denied — no verified scope/RoE (unsigned, tampered, or missing); a wired egress-gate grants nothing`;
  } else {
    const unknown = hasGit ? await gitEgressTargets(command, hosts) : [];
    denied = [
      // An address range (`nmap 10.0.0.0/24`) is never inside a host scope.
      ...hosts.filter((h) => h.includes("/") || !checkEgress(h, { allow: policy.egress.allow }).ok),
      ...unknown,
    ];
    why = `host(s) outside the signed egress scope: ${denied.join(", ")}`;
  }
  if (denied.length === 0) return recordGatePassed("gate-egress", payload, { hosts });
  await auditGateDeny("gate-egress", why, payload);
  return await gateDeny(
    "egress-gate",
    `${why}\nDeclare the host in .kit-profile.toml [scope].egress and ${PERSON_SIGNS}`,
  );
}

/**
 * `kit gate-fs` — PreToolUse fs-gate (exec-broker, Pillar 3). Reads the pending tool call on
 * stdin; a Write/Edit must target a path inside the SIGNED [scope].fs (default: the project
 * root), via the signed profile policy — fail-closed: a wired gate with no verified scope grants
 * nothing. Off-scope → exit 2 + audit. Non-write tool calls pass through.
 */
export async function cmdGateFs(): Promise<boolean> {
  const payload = await readHookPayload(true);
  if (payload === null) return true;
  if (typeof payload === "string") return await denyMalformed("gate-fs", "fs-gate");
  const { extractWriteFromHookPayload } = await import("../env-write-gate.js");
  const write = extractWriteFromHookPayload(payload);
  if (!write) return true; // not a file write → allow

  // Canonical exec-broker: signed profile scope → BrokerPolicy; the write must land under some
  // allowed root, checked with the shared decisions.checkFsWrite. No verified scope → deny.
  const { profileBrokerPolicy } = await import("../exec-broker/profile-policy.js");
  const { checkFsWrite } = await import("../exec-broker/decisions.js");
  const { checkFsWriteRealpath } = await import("../exec-broker/realpath-check.js");
  const { policyFsRoots } = await import("../exec-broker/policy.js");
  const { resolve } = await import("node:path");
  const { policy } = await profileBrokerPolicy(process.cwd());
  if (!policy) {
    const why = `write to ${write.filePath} denied — no verified scope/RoE (unsigned, tampered, or missing); a wired fs-gate grants nothing`;
    await auditGateDeny("gate-fs", why, payload);
    return await gateDeny("fs-gate", `${why}\nSign the profile scope: ${PERSON_SIGNS}`);
  }
  // Resolve the hook's path against the agent cwd, then require BOTH gates per root — the pure
  // string/traversal check AND the symlink-aware realpath check — exactly as the canonical broker
  // (broker.ts collectDenials) does. Without the realpath check a symlink inside a signed root
  // pointing outside would let the write escape scope (the enforcement point must not be weaker
  // than the broker it mirrors).
  const abs = resolve(process.cwd(), write.filePath);
  if (
    policyFsRoots(policy).some(
      (root) => checkFsWrite(abs, root).ok && checkFsWriteRealpath(abs, root).ok,
    )
  )
    return true;
  const why = `write outside the signed fs scope: ${write.filePath}`;
  await auditGateDeny("gate-fs", why, payload);
  return await gateDeny(
    "fs-gate",
    `${why}\nDeclare the path in .kit-profile.toml [scope].fs and ${PERSON_SIGNS}`,
  );
}

/**
 * `kit gate-limits` — PreToolUse per-session limits (session-limits.ts): wall-clock minutes, tool
 * calls and child agents from `.kit.toml [governance.agent]`. Opt-in, matched to every tool. No
 * limit set, or no session id in the payload → allow without counting.
 */
export async function cmdGateLimits(): Promise<boolean> {
  const payload = await readHookPayload(true);
  if (payload === null) return true;
  if (typeof payload === "string") return await denyMalformed("gate-limits", "limits-gate");
  const sessionId = sessionIdOf(payload);
  const tool = (payload as { tool_name?: unknown }).tool_name;
  if (!sessionId || typeof tool !== "string") return true;
  const { configuredSessionLimits } = await import("../agent-start-rate.js");
  const limits = await configuredSessionLimits();
  const sl = await import("../session-limits.js");
  if (!sl.hasLimits(limits)) return true;
  const { homedir } = await import("node:os");
  const path = sl.sessionStatePath(homedir(), sessionId);
  const input = (payload as { tool_input?: unknown }).tool_input;
  const now = new Date();
  const state = sl.openToolCall(sl.readSessionState(path), sl.toolCallKey(payload), now);
  const verdict = sl.decideSessionLimits(limits, state, tool, now, input);
  if ("next" in verdict) {
    sl.writeSessionState(path, verdict.next);
    return true;
  }
  const why = `${verdict.refuse}; ${sl.LIMIT_NEXT_STEP}`;
  await auditGateDeny("gate-limits", why, payload);
  return await gateDeny("limits-gate", why);
}

/** The `--format <fmt>` value for gate-bash (`--format cline` | `--format=cline`). */
function gateFormat(): string {
  const argv = process.argv;
  const eq = argv.find((a) => a.startsWith("--format="));
  if (eq) return eq.slice("--format=".length);
  const i = argv.indexOf("--format");
  return i !== -1 && i + 1 < argv.length ? argv[i + 1] : "";
}

/** Refuse on the harness's channel: true when the refusal is JSON on stdout, else exits 2. */
async function denyCommand(
  { reason, refusal }: Extract<BashGateVerdict, { block: true }>,
  payload: unknown,
): Promise<true> {
  await auditGateDeny("gate-bash", reason, payload);
  if (stdoutDeny(`kit install-gate: ${withNextStep(reason, refusal, ". ")}`)) return true;
  writeSync(2, `kit install-gate: BLOCKED: ${withNextStep(reason, refusal, "\n")}\n`);
  process.exit(2); // PreToolUse deny
}

/**
 * Gate each command of a tool call, then the list as one script (see cmdGateBash). Returns true
 * when a refusal was written on stdout; exits 2 on any other refusal; else what passed.
 */
async function gateEachCommand(
  commands: string[],
  payload: unknown,
): Promise<true | (Pick<BashGateVerdict, "checked"> & { notes: string[]; notices: string[] })> {
  const { decideBashGate } = await import("../install-gate.js");
  const { askFormat, maybeAskGateBash, notingPreviews } = await import("../gate-ask-policy.js");
  const { untriagedScriptsMode } = await import("../install-gate-untriaged.js");
  const untriaged = await untriagedScriptsMode(process.cwd()); // [policy].untriaged_scripts
  const { homedir } = await import("node:os");
  const { selfProtectCommandRefusal } = await import("../gate-self-protect.js");
  const notes: string[] = [];
  const notices: string[] = [];
  const previews: string[] = []; // asked about below, once nothing else refuses
  const checked: Awaited<ReturnType<typeof decideBashGate>>["checked"] = [];
  // Each command alone, then the list as one script: a `cd` or an `export` in one command
  // changes what the next one does, and only the script form keeps that context.
  const script = commands.length > 1 ? [commands.join("\n")] : [];
  for (const [i, command] of [...commands, ...script].entries()) {
    // kit's trail and the gate's wiring, also inside `bash -c '…'`, `eval '…'` and `$(…)`.
    const self = selfProtectCommandRefusal(command, process.cwd(), homedir());
    if (self && (await refuseTrail("gate-bash", self.reason, payload, self.refusal))) return true;
    const read = () => decideBashGate(command, undefined, process.cwd(), untriaged);
    const { result: verdict, previews: found } = await notingPreviews(read);
    if (verdict.block) return denyCommand(verdict, payload);
    previews.push(...found);
    if (i >= commands.length) break; // the script repeats the notes of its commands
    checked.push(...verdict.checked);
    notes.push(...(verdict.notes ?? []));
    if (verdict.notice) notices.push(verdict.notice);
  }
  const format = askFormat(gateFormat(), payload);
  if (await maybeAskGateBash(commands, format, gateActor(payload), previews)) return true;
  return { checked, notes, notices };
}

export { auditGateDeny, gateDeny, gateEachCommand, readHookPayload };
