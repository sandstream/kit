import { sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { sanitizeDisplayText } from "./display-text.js";
import { locateJsonObjectEntryFieldLines } from "./json-property-lines.js";
import {
  reportedPositionOrLabels,
  validatedFindingFile,
  type FindingSeverity,
} from "./reported-source-evidence.js";

function safeAgentFile(file: string | undefined): string | undefined {
  const normalized = file?.split(sep).join("/");
  if (!normalized || /^(?:[a-z]:|\/)|\\/i.test(normalized) || normalized.split("/").includes(".."))
    return undefined;
  return validatedFindingFile(normalized);
}

export function agentAuditEvidence(
  file: string | undefined,
  severity: FindingSeverity,
  pattern: string,
  lines: readonly (number | undefined)[] = [undefined],
): Pick<
  SecurityCheckResult,
  "hasFindings" | "findingSources" | "expectedLocatedFindingCount" | "expectedReportedFindingCount"
> {
  const shown = safeAgentFile(file);
  const findingSources = lines.map((line) => ({
    severity,
    evidence: reportedPositionOrLabels(shown, shown ? line : undefined, pattern),
  }));
  const located = findingSources.filter(({ evidence }) => evidence.status === "located").length;
  const reported = findingSources.length - located;
  return {
    hasFindings: true,
    findingSources,
    ...(located > 0 && { expectedLocatedFindingCount: located }),
    ...(reported > 0 && { expectedReportedFindingCount: reported }),
  };
}

const MCP_SECTIONS = ["mcpServers", "servers", "mcp"] as const;
type McpSection = (typeof MCP_SECTIONS)[number];
type HttpMcpServer = { section: McpSection; name: string; url: string };

function httpMcpServers(json: string): HttpMcpServer[] {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  const parsed = obj as Partial<Record<McpSection, unknown>> | null;
  return MCP_SECTIONS.flatMap((section) => {
    const servers = parsed?.[section];
    if (!servers || typeof servers !== "object") return [];
    return Object.entries(servers).flatMap(([name, def]) => {
      const url = (def as { url?: unknown })?.url;
      return typeof url === "string" && url.toLowerCase().startsWith("http:" + "//")
        ? [{ section, name, url }]
        : [];
    });
  });
}

/** Show a network origin and keep the rest of the address private. */
export function mcpUrlOrigin(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:"
      ? sanitizeDisplayText(parsed.origin)
      : "non-HTTP URL";
  } catch {
    return "malformed URL";
  }
}

const showServer = ({ name, url }: HttpMcpServer): string =>
  (sanitizeDisplayText(name) || "(unnamed)") + " → " + mcpUrlOrigin(url);

/** Cleartext MCP declarations, displayed without URL credentials or paths. */
export function auditMcpServers(json: string): string[] {
  return httpMcpServers(json).map(showServer);
}

/** True for a URL whose host is this machine. */
export function isLoopbackUrl(url: string): boolean {
  let host: string;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
  );
}

const CLEAR_TEXT_ROWS = {
  remote: {
    name: "cleartext MCP",
    severity: "medium",
    why: "on http://",
    suggestion: "use https:// MCP endpoints",
  },
  loopback: {
    name: "loopback MCP over http",
    severity: "low",
    why: "on this machine over http://",
    suggestion:
      "Check that the server listens on a loopback address such as 127.0.0.1 or requires a token.",
  },
} as const;

/** Group using parsed hosts. Use original JSON only when it supplies the observed values. */
export function cleartextMcpRows(
  source: string,
  json: string,
  {
    file,
    originalJson,
    includeLoopback = true,
  }: { file?: string; originalJson?: string; includeLoopback?: boolean } = {},
): SecurityCheckResult[] {
  const hits = httpMcpServers(json);
  if (hits.length === 0) return [];
  const groups: Record<keyof typeof CLEAR_TEXT_ROWS, HttpMcpServer[]> = {
    remote: [],
    loopback: [],
  };
  for (const hit of hits) groups[isLoopbackUrl(hit.url) ? "loopback" : "remote"].push(hit);
  const lines =
    originalJson === undefined
      ? undefined
      : locateJsonObjectEntryFieldLines(originalJson, MCP_SECTIONS, "url");
  return (["remote", "loopback"] as const).flatMap((kind) => {
    const servers = groups[kind];
    if (servers.length === 0 || (kind === "loopback" && !includeLoopback)) return [];
    const { name, severity, why, suggestion } = CLEAR_TEXT_ROWS[kind];
    const summary = servers.slice(0, 3).map(showServer).join("; ");
    const locations = servers.map(({ section, name }) => lines?.get(section)?.get(name));
    const row: SecurityCheckResult = {
      category: "exposure",
      name: name + " in " + source,
      status: "warn",
      severity,
      detail: servers.length + " MCP server(s) " + why + ": " + summary,
      suggestion,
      ...agentAuditEvidence(file, severity, "agent-mcp-cleartext-" + kind, locations),
    };
    return [row];
  });
}
