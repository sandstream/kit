/**
 * Unauthenticated HTTP authz probes driven by `buildRouteInventory()`.
 *
 * `kit security routes` statically lists routes with `admin`, `auth-flow`, or `id-param` shapes.
 * During `kit monkey-test run`, once the local loopback app server is listening, this module
 * sends safe read-only unauthenticated `GET` requests (`redirect: "manual"`, no cookies, no
 * `Authorization` header) to discovered `admin` and `id-param` routes:
 *  - An `admin` route returning HTTP 2xx without redirecting or rejecting (401/403/404) is a
 *    `high` `authz` finding.
 *  - An `id-param` route returning HTTP 2xx with a non-empty body (and no static auth guard
 *    detected) is a `medium` `authz` finding flagging potential missing auth / IDOR.
 *
 * Strictly bounded (max 25 GET/ALL routes, 5s timeout per request) and never mutates state.
 */
import { monkeyFinding, type MonkeyFinding } from "./monkey-test-contract.js";
import type { RouteEntry, RouteInventory } from "./route-inventory.js";

const MAX_PROBE_TARGETS = 25;
const DEFAULT_TIMEOUT_MS = 5_000;
const PROBE_ID = "kit-probe-1";

export interface RouteProbeTarget {
  route: RouteEntry;
  probePath: string;
  kind: "admin" | "id-param";
}

export interface RouteProbeResult {
  probed: number;
  findings: MonkeyFinding[];
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Substitute Express/Next/SvelteKit dynamic segments with a synthetic ID; null if unusable. */
export function concreteProbePath(rawPath: string): string | null {
  if (!rawPath.startsWith("/") || /[<>*"\s]/.test(rawPath)) return null;
  const filled = rawPath
    .replace(/\[\[\.\.\.[^\]]+\]\]/g, PROBE_ID)
    .replace(/\[\.\.\.[^\]]+\]/g, PROBE_ID)
    .replace(/\[[^\]]+\]/g, PROBE_ID)
    .replace(/:[A-Za-z_][A-Za-z0-9_]*/g, PROBE_ID);
  if (/[:[\]]/.test(filled)) return null;
  return filled;
}

/** Safe read-only (`GET`/`ALL`) `admin` and `id-param` routes to probe unauthenticated. Pure. */
export function unauthProbeTargets(inventory: RouteInventory): RouteProbeTarget[] {
  const seen = new Set<string>();
  const targets: RouteProbeTarget[] = [];
  for (const route of inventory.routes) {
    const method = route.method.toUpperCase();
    if (method !== "GET" && method !== "ALL") continue;
    const isAdmin = route.classes.includes("admin");
    const isIdParam = route.classes.includes("id-param");
    if (!isAdmin && !isIdParam) continue;
    const probePath = concreteProbePath(route.path);
    if (!probePath || seen.has(probePath)) continue;
    seen.add(probePath);
    targets.push({ route, probePath, kind: isAdmin ? "admin" : "id-param" });
    if (targets.length >= MAX_PROBE_TARGETS) break;
  }
  return targets;
}

async function probeOne(
  baseUrl: string,
  target: RouteProbeTarget,
  fetchFn: FetchLike,
  timeoutMs: number,
): Promise<MonkeyFinding | null> {
  const url = `${baseUrl.replace(/\/$/, "")}${target.probePath}`;
  let res: Response;
  try {
    res = await fetchFn(url, {
      method: "GET",
      redirect: "manual",
      headers: { Accept: "application/json, text/html;q=0.9, */*;q=0.8" },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return null;
  }
  if (res.status < 200 || res.status >= 300) return null;
  if (target.kind === "admin") {
    return monkeyFinding({
      severity: "high",
      area: "authz",
      title: `Unauthenticated access to admin route ${target.route.path} (HTTP ${res.status})`,
      role: "public",
      route: target.probePath,
      file: target.route.file,
      repro: `curl -i ${url}`,
      fix: "Require authentication and an admin/owner role check before serving this route (return 401/403 or redirect to login).",
    });
  }
  if (target.route.authGuardSeen.length > 0) return null;
  const body = await res.text().catch(() => "");
  if (body.trim().length === 0) return null;
  return monkeyFinding({
    severity: "medium",
    area: "authz",
    title: `Unauthenticated HTTP ${res.status} on id-param route ${target.route.path}`,
    role: "public",
    route: target.probePath,
    file: target.route.file,
    repro: `curl -i ${url}`,
    fix: "Verify this id-parameterized route enforces authentication and object-level ownership (IDOR guard), or return 401/403 for unauthenticated callers.",
  });
}

/** Run read-only unauthenticated HTTP probes against discovered `admin` and `id-param` routes. */
export async function probeUnauthenticatedRoutes(
  baseUrl: string,
  inventory: RouteInventory,
  opts: { fetchFn?: FetchLike; timeoutMs?: number } = {},
): Promise<RouteProbeResult> {
  const targets = unauthProbeTargets(inventory);
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const findings: MonkeyFinding[] = [];
  for (const target of targets) {
    const hit = await probeOne(baseUrl, target, fetchFn, timeoutMs);
    if (hit) findings.push(hit);
  }
  return { probed: targets.length, findings };
}

/** Run route-inventory authz probes for `root` and append findings + step onto a monkey run. */
export async function applyRouteAuthProbes(
  root: string,
  baseUrl: string,
  findings: MonkeyFinding[],
  steps: { name: string; status: "pass" | "warn" | "fail" | "skip"; detail: string }[],
  buildInventory: (dir: string) => RouteInventory,
): Promise<void> {
  const routeProbe = await probeUnauthenticatedRoutes(baseUrl, buildInventory(root));
  if (routeProbe.probed === 0) return;
  findings.push(...routeProbe.findings);
  steps.push({
    name: "route-auth",
    status: routeProbe.findings.length > 0 ? "fail" : "pass",
    detail: `${routeProbe.probed} route(s) probed, ${routeProbe.findings.length} exposure(s)`,
  });
}
