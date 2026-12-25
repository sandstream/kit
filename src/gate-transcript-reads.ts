/**
 * Record that an agent's shell command, or its read tool, asked to open another session's transcript.
 *
 * A session's transcript holds what the person said, what tools returned and sometimes a secret.
 * An agent that reads another session's gets all of it, and `gate-bash` said nothing
 * (kit-research `antarraksha-swarm-1200-vs-kit`; `decision-sweep-2026-12-21`, B344). The owner
 * chose a record first, not a stop: reading old sessions is also ordinary work, and the records
 * show how ordinary.
 *
 * - **What counts:** a path under Claude Code's `projects/`, Codex's `sessions/` or
 *   `archived_sessions/`, or Gemini CLI's `tmp/<id>/chats/`, in their home folders. A path that
 *   names this session's own id is not another session.
 * - **What is written:** one audit event with the harness whose transcripts were named. Never the
 *   path or the command, which name the person's projects.
 * - **What is not seen:** Claude Code's `Read` tool, which kit does not hook, and a path a command
 *   builds from variables or reaches after `cd`.
 *
 * Nothing here changes a verdict, and a call the gate then refuses is recorded too: a failed write is
 * dropped.
 */
import { gateActor } from "./gate-actor.js";
import { resolve } from "node:path";
import { readToolPaths } from "./install-gate-read-tools.js";

/** Where each harness keeps its sessions, as a path fragment in either separator. */
const STORES: readonly [harness: string, pattern: RegExp][] = [
  ["claude-code", /(?:\.claude|\$\{?CLAUDE_CONFIG_DIR\}?)[\\/]+projects(?:[\\/][^\s"';|&<>()]*)?/g],
  ["codex", /(?:\.codex|\$\{?CODEX_HOME\}?)[\\/]+(?:archived_)?sessions(?:[\\/][^\s"';|&<>()]*)?/g],
  ["gemini-cli", /\.gemini[\\/]+tmp[\\/][^\s"';|&<>()]*chats[^\s"';|&<>()]*/g],
];

/** Claude Code keeps a project's memory notes beside its transcripts. */
const NOT_TRANSCRIPTS = /[\\/]memory(?:[\\/]|$)/;

/** The harnesses whose stored sessions `texts` name, leaving out paths of session `own`. Pure. */
export function transcriptStoresRead(texts: readonly string[], own: string): string[] {
  return STORES.filter(([, pattern]) =>
    texts.some((text) =>
      [...text.matchAll(pattern)].some(
        ([path]) => !(own && path.includes(own)) && !NOT_TRANSCRIPTS.test(path),
      ),
    ),
  ).map(([harness]) => harness);
}

/** Write the record for one tool call, if it asked to open another session's transcript. */
export async function recordTranscriptReads(
  payload: unknown,
  commands: readonly string[],
): Promise<void> {
  const id = (payload as { session_id?: unknown } | null)?.session_id;
  const own = typeof id === "string" ? id : "";
  const stores = transcriptStoresRead([...commands, ...readToolPaths(payload)], own);
  if (stores.length === 0) return;
  try {
    const { loadConfig } = await import("./config.js");
    const { mergeGovernanceConfigAsync } = await import("./governance.js");
    const { logAuditEvent } = await import("./audit.js");
    // No .kit.toml is not "no audit": the event is recorded with the defaults, as a deny is.
    const config = await loadConfig(resolve(process.cwd(), ".kit.toml")).catch(() => undefined);
    const governance = await mergeGovernanceConfigAsync(config?.governance);
    await logAuditEvent(governance, {
      operation: "transcript-read",
      environment: governance.environment,
      success: true,
      metadata: {
        phase: "pretooluse",
        stores: stores.join(","),
        ...gateActor(payload),
      },
    });
  } catch {
    // best-effort: a record never changes a gate verdict
  }
}
