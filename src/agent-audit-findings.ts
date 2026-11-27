import { sep } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import { locateJsonObjectPropertyLines } from "./json-property-lines.js";
import {
  reportedPositionOrLabels,
  validatedFindingFile,
  type FindingSeverity,
} from "./reported-source-evidence.js";

function safeAgentFile(file: string): string | undefined {
  const normalized = file.split(sep).join("/");
  if (/^(?:[a-z]:|\/)|\\/i.test(normalized) || normalized.split("/").includes(".."))
    return undefined;
  return validatedFindingFile(normalized);
}

export function agentAuditEvidence(
  file: string,
  severity: FindingSeverity,
  pattern: string,
  lines: readonly (number | undefined)[] = [undefined],
): Pick<
  SecurityCheckResult,
  "hasFindings" | "findingSources" | "expectedLocatedFindingCount" | "expectedReportedFindingCount"
> {
  if (lines.length === 0) return {};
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

type HttpMcpSection = "mcpServers" | "servers" | "mcp";
type HttpMcpServer = { section: HttpMcpSection; name: string; url: string };

function httpMcpServers(json: string): HttpMcpServer[] {
  let obj: unknown;
  try {
    obj = JSON.parse(json);
  } catch {
    return [];
  }
  const parsed = obj as Partial<Record<HttpMcpSection, unknown>> | null;
  const sections: HttpMcpSection[] = ["mcpServers", "servers", "mcp"];
  return sections.flatMap((section) => {
    const servers = parsed?.[section];
    if (!servers || typeof servers !== "object") return [];
    return Object.entries(servers).flatMap(([name, def]) => {
      const url = (def as { url?: string })?.url;
      return typeof url === "string" && url.toLowerCase().startsWith("http:" + "//")
        ? [{ section, name, url }]
        : [];
    });
  });
}

function shownMcpServer({ name, url }: HttpMcpServer): string {
  try {
    return `${name} → ${new URL(url).origin}`;
  } catch {
    return `${name} → malformed HTTP URL`;
  }
}

/** Cleartext MCP declarations, displayed without URL credentials, paths or arguments. */
export function auditMcpServers(json: string): string[] {
  return httpMcpServers(json).map(shownMcpServer);
}

/** True for a URL whose host is this machine: `localhost`, `*.localhost`, 127.0.0.0/8 or `::1`. */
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

export function cleartextMcpRows(
  rel: string,
  json: string,
  originalJson?: string,
): SecurityCheckResult[] {
  const hits = httpMcpServers(json);
  const loopback = hits.filter(({ url }) => isLoopbackUrl(url));
  const remote = hits.filter(({ url }) => !isLoopbackUrl(url));
  const rows: SecurityCheckResult[] = [];
  const summaries = (servers: HttpMcpServer[]) =>
    servers.slice(0, 3).map(shownMcpServer).join("; ");
  const lines = (servers: HttpMcpServer[]) =>
    servers.map(({ section, name }) =>
      originalJson === undefined
        ? undefined
        : locateJsonObjectPropertyLines(originalJson, [section, name])?.get("url"),
    );
  if (remote.length > 0) {
    rows.push({
      category: "exposure",
      name: `cleartext MCP in ${rel}`,
      status: "warn",
      severity: "medium",
      detail: `${remote.length} MCP server(s) on http://: ${summaries(remote)}`,
      suggestion: "use https:// MCP endpoints",
      ...agentAuditEvidence(rel, "medium", "agent-mcp-cleartext-remote", lines(remote)),
    });
  }
  if (loopback.length > 0) {
    rows.push({
      category: "exposure",
      name: `loopback MCP over http in ${rel}`,
      status: "warn",
      severity: "low",
      detail: `${loopback.length} MCP server(s) on this machine over http://: ${summaries(loopback)}`,
      suggestion:
        "kit cannot see what the server binds to: check it listens on 127.0.0.1, not 0.0.0.0, or requires a token",
      ...agentAuditEvidence(rel, "low", "agent-mcp-cleartext-loopback", lines(loopback)),
    });
  }
  return rows;
}
