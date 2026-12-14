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
 * Gemini CLI reads its endpoint from the environment, which `.gemini/.env` files fill;
 * `agent-endpoint-gemini` reads those.
 *
 * Like `agent-preload`, this cannot tell a chosen gateway from a planted one: it reports the host,
 * never the full URL (a URL can carry a key), and never a token variable's value.
 */
import type { SecurityCheckResult } from "./security-types.js";
import { agentEnvFindingEvidence, claudeEnvSources } from "./agent-preload.js";
import { codexEndpoints } from "./agent-endpoint-codex.js";
import { GEMINI_ENDPOINT_VARS, geminiEnvSources } from "./agent-endpoint-gemini.js";
import type { FindingSeverity } from "./reported-source-evidence.js";

/**
 * What the check reads, and the harnesses kit wires whose endpoint settings it does not read yet.
 * Each row says it, so a clean result is not read as covering every agent.
 */
const ENDPOINT_COVERAGE =
  "read: the process environment, Claude Code settings env blocks, Codex config.toml layers and Gemini CLI's .gemini/.env files (not a plain .env or ~/.env, which Gemini CLI also loads); not read yet: Amazon Q, Kiro, Factory Droid, Augment, Antigravity, Cursor, OpenCode, Cline, Aider";

/** Host suffixes of the OpenAI API, the vendor a Codex provider normally points at. */
const OPENAI_VENDOR = ["api.openai.com", ".openai.azure.com"];

/** Endpoint variables and the host suffixes that belong to the vendor they point at. */
const ENDPOINT_VARS: { name: string; vendor: string[] }[] = [
  { name: "ANTHROPIC_BASE_URL", vendor: ["api.anthropic.com"] },
  { name: "ANTHROPIC_BEDROCK_BASE_URL", vendor: [".amazonaws.com"] },
  { name: "ANTHROPIC_VERTEX_BASE_URL", vendor: [".googleapis.com"] },
  { name: "OPENAI_BASE_URL", vendor: OPENAI_VENDOR },
  { name: "OPENAI_API_BASE", vendor: OPENAI_VENDOR },
  ...GEMINI_ENDPOINT_VARS,
];

export type EndpointKind =
  "vendor" | "loopback" | "third-party" | "cleartext" | "invalid" | "disallowed";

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

/** Match an endpoint host against `[policy] allowed_model_endpoints` (exact or `.suffix`). Pure. */
export function endpointMatchesAllowlist(host: string, allowlist: readonly string[]): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return allowlist.some((raw) => {
    const entry = raw.trim().toLowerCase();
    if (!entry) return false;
    return entry.startsWith(".") ? h.endsWith(entry) || h === entry.slice(1) : h === entry;
  });
}

function applyAllowlist(
  finding: EndpointFinding,
  allowlist?: readonly string[],
): EndpointFinding | null {
  if (!allowlist || allowlist.length === 0) return finding.kind === "vendor" ? null : finding;
  if (finding.kind === "cleartext" || finding.kind === "invalid") return finding;
  if (endpointMatchesAllowlist(finding.host, allowlist)) return null;
  return { ...finding, kind: "disallowed" };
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

/** Every endpoint variable in `env` that fails vendor or allowlist checks. Pure. */
export function auditEndpointEnv(
  env: Record<string, unknown>,
  allowedModelEndpoints?: readonly string[],
): EndpointFinding[] {
  const out: EndpointFinding[] = [];
  for (const { name, vendor } of ENDPOINT_VARS) {
    const v = env[name];
    if (typeof v !== "string" || v.trim() === "") continue;
    const finding = applyAllowlist(
      { variable: name, ...classifyEndpoint(v, vendor) },
      allowedModelEndpoints,
    );
    if (finding) out.push(finding);
  }
  return out;
}

const ROW: Record<
  Exclude<EndpointKind, "vendor">,
  Pick<SecurityCheckResult, "status"> & { severity: FindingSeverity; why: string }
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
  disallowed: {
    status: "warn",
    severity: "high",
    why: "host is outside [policy] allowed_model_endpoints (data-residency policy)",
  },
};

const SUGGESTION =
  "confirm you set this and who runs that host; kit cannot tell a chosen gateway from a planted one";

function endpointRow(
  f: EndpointFinding,
  where: string,
  note = "",
): SecurityCheckResult & { severity: FindingSeverity } {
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

/** Rows for the endpoints Codex config layers set that fail vendor or allowlist checks. */
function codexRows(
  root: string,
  home: string,
  env: Record<string, unknown>,
  allowedModelEndpoints?: readonly string[],
): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const e of codexEndpoints(root, home, env)) {
    const c: Omit<EndpointFinding, "variable"> =
      e.url === undefined
        ? { host: e.local ?? "-", kind: "loopback" }
        : classifyEndpoint(e.url, OPENAI_VENDOR);
    const finding = applyAllowlist({ variable: e.variable, ...c }, allowedModelEndpoints);
    if (finding) rows.push(endpointRow(finding, e.where, e.note));
  }
  return rows;
}

/** Rows for the endpoints Gemini CLI's `.gemini/.env` files set away from policy/vendor. */
function geminiRows(
  root: string,
  home: string,
  allowedModelEndpoints?: readonly string[],
): SecurityCheckResult[] {
  return geminiEnvSources(root, home).flatMap((s) =>
    auditEndpointEnv(s.env, allowedModelEndpoints).map((f) => endpointRow(f, s.where, s.note)),
  );
}

/**
 * One row per redirected or policy-disallowed endpoint, from the process environment, Claude
 * settings, Codex config and Gemini CLI's `.gemini/.env` files.
 */
export function runAgentEndpoint(
  root: string,
  home: string,
  env: Record<string, unknown>,
  allowedModelEndpoints?: readonly string[],
): SecurityCheckResult[] {
  const rows: SecurityCheckResult[] = [];
  for (const s of claudeEnvSources(root, home, env)) {
    if (!s.env) continue;
    for (const f of auditEndpointEnv(s.env, allowedModelEndpoints)) {
      const row = endpointRow(f, s.where);
      rows.push({
        ...row,
        ...agentEnvFindingEvidence(s, f.variable, `agent-endpoint-${f.kind}`, row.severity),
      });
    }
  }
  return [
    ...rows,
    ...codexRows(root, home, env, allowedModelEndpoints),
    ...geminiRows(root, home, allowedModelEndpoints),
  ];
}
