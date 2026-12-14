/**
 * HAR (HTTP Archive 1.2) credential redaction (`rea-mitmproxy-har-vs-kit`).
 *
 * Browser DevTools and mitmproxy `.har` captures record full `Cookie`, `Set-Cookie`,
 * `Authorization`, `X-Api-Key`, OAuth query strings, and request/response bodies in plaintext.
 * Before sharing a capture with an AI coding agent or attaching it to an issue, `redactHar()`
 * strips sensitive headers, cookies, auth-bearing query/form params, and secret-shaped text
 * using kit's `redactSecrets()`. Pure, deterministic, no network.
 */
import { redactSecrets } from "./utils/redactSecrets.js";

const REDACTED = "[REDACTED]";

const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session-token|x-session-id|x-secret|x-signature|x-hub-signature(?:-256)?|stripe-signature)$/i;

const SENSITIVE_PARAM_RE =
  /(?:^|[_-])(?:token|access_token|refresh_token|id_token|api_?key|secret|password|passwd|pwd|auth|session|cookie|code|code_verifier|sig|signature|key|jwt|bearer)$/i;

export interface HarRedactStats {
  entries: number;
  headersRedacted: number;
  cookiesRedacted: number;
  paramsRedacted: number;
  bodyRedactions: number;
}

interface HarNameValue {
  name?: unknown;
  value?: unknown;
}

function redactHeaders(headers: unknown, stats: HarRedactStats): void {
  if (!Array.isArray(headers)) return;
  for (const h of headers as HarNameValue[]) {
    if (!h || typeof h !== "object") continue;
    const name = typeof h.name === "string" ? h.name.trim() : "";
    if (SENSITIVE_HEADER_RE.test(name)) {
      h.value = REDACTED;
      stats.headersRedacted++;
    } else if (typeof h.value === "string") {
      const next = redactSecrets(h.value);
      if (next !== h.value) {
        h.value = next;
        stats.headersRedacted++;
      }
    }
  }
}

function redactCookies(cookies: unknown, stats: HarRedactStats): void {
  if (!Array.isArray(cookies)) return;
  for (const c of cookies as HarNameValue[]) {
    if (!c || typeof c !== "object") continue;
    if (typeof c.value === "string" && c.value !== "" && c.value !== REDACTED) {
      c.value = REDACTED;
      stats.cookiesRedacted++;
    }
  }
}

function redactParams(params: unknown, stats: HarRedactStats): void {
  if (!Array.isArray(params)) return;
  for (const p of params as HarNameValue[]) {
    if (!p || typeof p !== "object") continue;
    const name = typeof p.name === "string" ? p.name.trim() : "";
    if (SENSITIVE_PARAM_RE.test(name)) {
      p.value = REDACTED;
      stats.paramsRedacted++;
    } else if (typeof p.value === "string") {
      const next = redactSecrets(p.value);
      if (next !== p.value) {
        p.value = next;
        stats.paramsRedacted++;
      }
    }
  }
}

function redactUrlString(raw: string, stats: HarRedactStats): string {
  try {
    const u = new URL(raw);
    let changed = false;
    if (u.password) {
      u.password = REDACTED;
      changed = true;
    }
    for (const [k, v] of [...u.searchParams.entries()]) {
      if (SENSITIVE_PARAM_RE.test(k)) {
        u.searchParams.set(k, REDACTED);
        stats.paramsRedacted++;
        changed = true;
      } else {
        const clean = redactSecrets(v);
        if (clean !== v) {
          u.searchParams.set(k, clean);
          stats.paramsRedacted++;
          changed = true;
        }
      }
    }
    return redactSecrets(changed ? u.toString() : raw);
  } catch {
    return redactSecrets(raw);
  }
}

function redactTextHolder(
  holder: Record<string, unknown> | undefined,
  stats: HarRedactStats,
): void {
  if (!holder || typeof holder.text !== "string") return;
  const next = redactSecrets(holder.text);
  if (next !== holder.text) {
    holder.text = next;
    stats.bodyRedactions++;
  }
}

function redactEntry(entry: Record<string, unknown>, stats: HarRedactStats): void {
  const req = entry.request as Record<string, unknown> | undefined;
  if (req && typeof req === "object") {
    if (typeof req.url === "string") req.url = redactUrlString(req.url, stats);
    redactHeaders(req.headers, stats);
    redactCookies(req.cookies, stats);
    redactParams(req.queryString, stats);
    const postData = req.postData as Record<string, unknown> | undefined;
    if (postData && typeof postData === "object") {
      redactParams(postData.params, stats);
      redactTextHolder(postData, stats);
    }
  }
  const res = entry.response as Record<string, unknown> | undefined;
  if (res && typeof res === "object") {
    redactHeaders(res.headers, stats);
    redactCookies(res.cookies, stats);
    redactTextHolder(res.content as Record<string, unknown> | undefined, stats);
  }
}

/**
 * Redact credentials, cookies, auth headers, and secret-shaped tokens from a HAR JSON string.
 * Throws an Error when the input is not valid HAR JSON. Pure.
 */
export function redactHar(rawJson: string): { redacted: string; stats: HarRedactStats } {
  let doc: { log?: { entries?: unknown } };
  try {
    doc = JSON.parse(rawJson) as { log?: { entries?: unknown } };
  } catch {
    throw new Error("Input is not valid JSON");
  }
  if (!doc || typeof doc !== "object" || !doc.log || !Array.isArray(doc.log.entries)) {
    throw new Error("Input is not a valid HAR archive (missing log.entries array)");
  }
  const stats: HarRedactStats = {
    entries: 0,
    headersRedacted: 0,
    cookiesRedacted: 0,
    paramsRedacted: 0,
    bodyRedactions: 0,
  };
  for (const entry of doc.log.entries) {
    if (!entry || typeof entry !== "object") continue;
    stats.entries++;
    redactEntry(entry as Record<string, unknown>, stats);
  }
  return { redacted: `${JSON.stringify(doc, null, 2)}\n`, stats };
}
