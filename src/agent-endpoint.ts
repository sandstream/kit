/**
 * Model endpoints redirected away from the vendor.
 *
 * One variable sends every prompt, every tool result and every secret an agent reads to another
 * host: `ANTHROPIC_BASE_URL` for Claude Code, `OPENAI_BASE_URL` for Codex and the OpenAI SDKs.
 * People set it on purpose (a gateway, a logging proxy, a router across accounts), and a planted
 * `env` block in `.claude/settings.json` can set it silently. Either way the host at the other end
 * sees everything, so kit names it.
 *
 * Codex also sets its endpoint in `config.toml` (`model_providers.<id>.base_url`, `openai_base_url`,
 * a built-in local `model_provider`); `agent-endpoint-codex` reads those layers.
 *
 * Like `agent-preload`, this cannot tell a chosen gateway from a planted one: it reports the host,
 * never the full URL (a URL can carry a key), and never a token variable's value.
 */
import type { SecurityCheckResult } from "./check-security.js";
import { claudeEnvSources } from "./agent-preload.js";
import { codexEndpoints } from "./agent-endpoint-codex.js";

/**
 * What the check reads, and the harnesses kit wires whose endpoint settings it does not read yet.
 * Each row says it, so a clean result is not read as covering every agent.
 */
const ENDPOINT_COVERAGE =
  "read: the process environment, Claude Code settings env blocks and Codex config.toml layers; not read yet: Amazon Q, Kiro, Factory Droid, Augment, Antigravity, Gemini CLI, Cursor, OpenCode, Cline, Aider";

/** Host suffixes of the OpenAI API, the vendor a Codex provider normally points at. */
const OPENAI_VENDOR = ["api.openai.com", ".openai.azure.com"];

/** Endpoint variables and the host suffixes that belong to the vendor they point at. */
const ENDPOINT_VARS: { name: string; vendor: string[] }[] = [
  { name: "ANTHROPIC_BASE_URL", vendor: ["api.anthropic.com"] },
  { name: "ANTHROPIC_BEDROCK_BASE_URL", vendor: [".amazonaws.com"] },
  { name: "ANTHROPIC_VERTEX_BASE_URL", vendor: [".googleapis.com"] },
  { name: "OPENAI_BASE_URL", vendor: OPENAI_VENDOR },
  { name: "OPENAI_API_BASE", vendor: OPENAI_VENDOR },
];

export type EndpointKind = "vendor" | "loopback" | "third-party" | "cleartext" | "invalid";

export interface EndpointFinding {
  variable: string;
  /** The host only; `-` when the value is not a URL. */
  host: string;
  kind: EndpointKind;
}

function isLoopbackHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "localhost" || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
}

function matchesVendor(host: string, vendor: string[]): boolean {
  const h = host.toLowerCase();
  return vendor.some((v) => (v.startsWith(".") ? h.endsWith(v) : h === v));
}

/** What one endpoint value points at. Pure. */
export function classifyEndpoint(
  value: string,
  vendor: string[],
): Omit<EndpointFinding, "variable"> {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return { host: "-", kind: "invalid" };
  }
  const host = url.hostname;
  if (isLoopbackHost(host)) return { host, kind: "loopback" };
  if (url.protocol !== "https:") return { host, kind: "cleartext" };
  return { host, kind: matchesVendor(host, vendor) ? "vendor" : "third-party" };
}

/** Every endpoint variable in `env` that does not point at its vendor over HTTPS. Pure. */
export function auditEndpointEnv(env: Record<string, unknown>): EndpointFinding[] {
  const out: EndpointFinding[] = [];
  for (const { name, vendor } of ENDPOINT_VARS) {
    const v = env[name];
    if (typeof v !== "string" || v.trim() === "") continue;
    const c = classifyEndpoint(v, vendor);
    if (c.kind !== "vendor") out.push({ variable: name, ...c });
  }
  return out;
}

const ROW: Record<
  Exclude<EndpointKind, "vendor">,
  Pick<SecurityCheckResult, "status" | "severity"> & { why: string }
> = {
  cleartext: {
    status: "fail",
    severity: "high",
    why: "model traffic goes over plain HTTP: every prompt, tool result and secret crosses the network unencrypted",
  },
  "third-party": {
    status: "warn",
    severity: "medium",
    why: "a host that is not the vendor's receives every prompt, tool result and secret the agent reads",
  },
  loopback: {
    status: "warn",
    severity: "low",
    why: "a local process (a gateway or logging proxy) receives every prompt, tool result and secret",
  },
  invalid: {
    status: "warn",
    severity: "low",
    why: "the value is not a URL, so the client's behaviour is undefined",
  },
};

const SUGGESTION =
  "confirm you set this and who runs that host; kit cannot tell a chosen gateway from a planted one";

function endpointRow(f: EndpointFinding, where: string, note = ""): SecurityCheckResult {
  const r = ROW[f.kind as Exclude<EndpointKind, "vendor">];
  return {
    category: "exposure",
    name: `${f.variable} points at ${f.host} (${where})`,
    status: r.status,
    severity: r.severity,
    detail: `${f.variable}: ${r.why}${note ? ` (${note})` : ""}. ${capital(ENDPOINT_COVERAGE)}`,
    suggestion: SUGGESTION,
  };
}

function capital(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Rows for the endpoints Codex config layers set that do not point at OpenAI over HTTPS. */
function codexRows(
  root: string,
  home: string,
  env: Record<string, unknown>,
): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const e of codexEndpoints(root, home, env)) {
    const c: Omit<EndpointFinding, "variable"> =
      e.url === undefined
        ? { host: e.local ?? "-", kind: "loopback" }
        : classifyEndpoint(e.url, OPENAI_VENDOR);
    if (c.kind !== "vendor")
      rows.push(endpointRow({ variable: e.variable, ...c }, e.where, e.note));
  }
  return rows;
}

/**
 * One row per redirected endpoint, from the process environment, Claude settings and Codex config.
 */
export function runAgentEndpoint(
  root: string,
  home: string,
  env: Record<string, unknown>,
): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const s of claudeEnvSources(root, home, env)) {
    if (!s.env) continue;
    for (const f of auditEndpointEnv(s.env)) rows.push(endpointRow(f, s.where));
  }
  return [...rows, ...codexRows(root, home, env)];
}
