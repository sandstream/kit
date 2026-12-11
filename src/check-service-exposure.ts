/**
 * `kit check` rows Ollama and Remote API: is a local service listening beyond loopback?
 *
 * Read without a shell, so the rows work on Windows too. They used to run
 * `sh -c "command -v ollama && ollama ps"` and `sh -c "ss … | grep … || netstat -tlnp …"`: Windows
 * has no `sh`, so the Ollama row said `not installed` even with Ollama installed, and macOS's
 * `netstat` rejects `-tlnp`. Now `ollama ps` runs by argv, and the listener table comes from
 * `readListeners` (`/proc/net/tcp`, `ss`, `netstat` per platform), as the AI dev servers row reads it.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { isLoopbackHost, readListeners, type Listener } from "./check-ai-devservers.js";
import { reportedFindingLabels } from "./reported-source-evidence.js";
import type { SecurityCheckResult } from "./security-types.js";

const exec = promisify(execFile);

const OLLAMA_PORT = 11434;
const REMOTE_API_PORT = 3199;

/** Whether `ollama ps` ran: `absent` when there is no ollama on PATH, `stopped` when it failed. */
export type OllamaState = "running" | "stopped" | "absent";

/** A wildcard bind: every interface (`0.0.0.0`, `::`, `0:0:0:0:0:0:0:0`, `*`). */
function isAllInterfaces(host: string): boolean {
  return (
    host === "0.0.0.0" ||
    host === "::" ||
    host === "*" ||
    (host.includes(":") && /^[0:]+$/.test(host))
  );
}

function exposureFinding(rule: "ollama" | "remote-api", wildcard: boolean) {
  const pattern = `${rule}-${wildcard ? "wildcard" : "non-loopback"}-listener`;
  const severity = "medium" as const;
  return {
    severity,
    hasFindings: true as const,
    expectedReportedFindingCount: 1,
    findingSources: [{ severity, evidence: reportedFindingLabels(undefined, pattern) }],
  };
}

function hostsOn(listeners: Listener[], port: number): string[] {
  return listeners.filter((l) => l.port === port).map((l) => l.host);
}

/**
 * The Ollama row for `ollama ps`'s outcome and this machine's listeners. Pure.
 *
 * Exposure comes from the listening socket on 11434, never from whether the CLI is on PATH: Ollama
 * in a container or a desktop app listens with no `ollama` binary in this shell's PATH, and it used
 * to read "not installed" while bound to 0.0.0.0. A routable address (a LAN IP, a global IPv6)
 * warns, as the Remote API row and the AI dev servers row do; it used to read "could not determine
 * exposure". The CLI state only words the row when nothing listens.
 */
export function ollamaRow(state: OllamaState, listeners: Listener[] | null): SecurityCheckResult {
  const row = (status: SecurityCheckResult["status"], detail: string): SecurityCheckResult => ({
    category: "exposure",
    name: "Ollama",
    status,
    detail,
  });
  const noCli = state === "absent" ? "; ollama not on PATH, so a container or app owns it" : "";
  if (listeners === null) {
    if (state === "absent")
      return { ...row("skip", "not installed"), evidenceStatus: "unavailable" };
    if (state === "stopped")
      return { ...row("skip", "not running"), evidenceStatus: "unavailable" };
    return { ...row("skip", "could not check network exposure"), evidenceStatus: "unavailable" };
  }
  const hosts = hostsOn(listeners, OLLAMA_PORT);
  if (hosts.some(isAllInterfaces)) {
    return {
      ...row("warn", `exposed on all interfaces (0.0.0.0)${noCli}`),
      ...exposureFinding("ollama", true),
    };
  }
  const routable = hosts.filter((h) => !isLoopbackHost(h));
  if (routable.length > 0) {
    return {
      ...row(
        "warn",
        `listening on a non-loopback address (${routable.join(", ")}); verify firewall / bind to 127.0.0.1${noCli}`,
      ),
      ...exposureFinding("ollama", false),
    };
  }
  if (hosts.length > 0) return row("pass", "localhost only");
  if (state === "absent") return { ...row("skip", "not installed"), evidenceStatus: "missing" };
  if (state === "stopped") return { ...row("skip", "not running"), evidenceStatus: "missing" };
  return { ...row("skip", "could not determine exposure"), evidenceStatus: "missing" };
}

/** The Remote API row for this machine's listeners. Pure. */
export function remoteApiRow(listeners: Listener[] | null): SecurityCheckResult {
  const row = (status: SecurityCheckResult["status"], detail: string): SecurityCheckResult => ({
    category: "exposure",
    name: "Remote API",
    status,
    detail,
  });
  if (listeners === null) {
    return { ...row("skip", "could not check network exposure"), evidenceStatus: "unavailable" };
  }
  const hosts = hostsOn(listeners, REMOTE_API_PORT);
  if (hosts.length === 0) {
    return { ...row("skip", `not running on port ${REMOTE_API_PORT}`), evidenceStatus: "missing" };
  }
  if (hosts.some(isAllInterfaces)) {
    return {
      ...row("warn", "exposed on all interfaces (verify firewall)"),
      ...exposureFinding("remote-api", true),
    };
  }
  if (hosts.every(isLoopbackHost)) return row("pass", "localhost only");
  // Listening on a routable interface (a LAN IP, a global IPv6): "localhost only" here would
  // greenlight an exposed approval/audit API.
  return {
    ...row("warn", "listening on a non-loopback address (verify firewall / bind to 127.0.0.1)"),
    ...exposureFinding("remote-api", false),
  };
}

/** Runs `ollama ps` by argv, no shell. On Windows, execFile finds `ollama.exe` on PATH. */
async function ollamaState(): Promise<OllamaState> {
  try {
    await exec("ollama", ["ps"], { timeout: 5_000, windowsHide: true });
    return "running";
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "ENOENT" ? "absent" : "stopped";
  }
}

/** `kit check`'s Ollama and Remote API rows, reusing `listeners` when already captured. */
export async function checkServiceExposure(
  listeners?: Listener[] | null,
): Promise<SecurityCheckResult[]> {
  const state = await ollamaState();
  const table = listeners === undefined ? await readListeners() : listeners;
  return [ollamaRow(state, table), remoteApiRow(table)];
}
