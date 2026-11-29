import { scannerRecord } from "./check-scanner-evidence.js";
import type { AdvisoryDeps, PackageRef } from "./dependency-surface-advisories.js";
import { parseJsonObject } from "./utils/json-object.js";

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const MAX_PAGES = 8;
export const MAX_DEPENDENCY_ADVISORY_IDS = 200;
const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/u;
const PAGE_TOKEN = /^[!-~]{1,8192}$/u;

type Gap = { status: "partial" | "malformed" | "unavailable"; reason: string };
export type BatchAdvisoryObservation = { ids: string[]; complete: boolean; gap?: Gap };

type Pending = {
  target: PackageRef;
  ids: Set<string>;
  tokens: Set<string>;
  token?: string;
  gap?: Gap;
};

const malformedResponse: Gap = {
  status: "malformed",
  reason: "OSV returned an invalid batch response",
};
const malformedResult: Gap = {
  status: "malformed",
  reason: "OSV returned an invalid batch result",
};
const malformedAdvisory: Gap = {
  status: "malformed",
  reason: "OSV returned an invalid advisory record",
};
const idLimit: Gap = { status: "partial", reason: "OSV exceeded the advisory ID limit" };

export function isDependencyAdvisoryId(value: unknown): value is string {
  return typeof value === "string" && ADVISORY_ID.test(value);
}

function transportGap(error: unknown): Gap {
  const message = error instanceof Error ? error.message : "";
  if (message === "OSV response byte limit exceeded")
    return { status: "partial", reason: "OSV batch response exceeded the byte limit" };
  const status = /^(?:OSV returned )?HTTP ([1-5]\d{2})(?:[ \t]|$)/u.exec(message)?.[1];
  return {
    status: "unavailable",
    reason: status ? `OSV returned HTTP ${status}` : "OSV advisory request failed",
  };
}

async function queryPage(
  pending: Pending[],
  post: AdvisoryDeps["post"],
): Promise<{ results: unknown[] } | { gap: Gap }> {
  const queries = pending.map(({ target, token }) => ({
    package: { name: target.name, ecosystem: "npm" },
    version: target.version,
    page_token: token,
  }));
  let raw: string;
  try {
    raw = await post(OSV_BATCH_URL, JSON.stringify({ queries }));
  } catch (error) {
    return { gap: transportGap(error) };
  }
  if (typeof raw !== "string") return { gap: malformedResponse };
  if (Buffer.byteLength(raw) > MAX_RESPONSE_BYTES) {
    return { gap: { status: "partial", reason: "OSV batch response exceeded the byte limit" } };
  }
  const doc = parseJsonObject(Buffer.from(raw), MAX_RESPONSE_BYTES);
  if ("issues" in doc || Object.keys(doc.value).length !== 1) return { gap: malformedResponse };
  const { results } = doc.value;
  if (!Array.isArray(results) || results.length !== pending.length)
    return { gap: malformedResponse };
  return { results };
}

function collectIds(ids: Set<string>, vulns: unknown): Gap | undefined {
  if (vulns === undefined) return;
  if (!Array.isArray(vulns))
    return { status: "malformed", reason: "OSV returned an invalid advisory list" };
  let gap: Gap | undefined;
  for (const advisory of vulns) {
    if (!scannerRecord(advisory) || !isDependencyAdvisoryId(advisory.id)) {
      gap = malformedAdvisory;
      continue;
    }
    if (ids.size === MAX_DEPENDENCY_ADVISORY_IDS && !ids.has(advisory.id)) return idLimit;
    ids.add(advisory.id);
    if (
      Object.keys(advisory).some((key) => key !== "id" && key !== "modified") ||
      (advisory.modified !== undefined &&
        (typeof advisory.modified !== "string" || !Number.isFinite(Date.parse(advisory.modified))))
    ) {
      gap = malformedAdvisory;
    }
  }
  return gap;
}

function observePage(state: Pending, value: unknown, page: number): boolean {
  if (!scannerRecord(value)) {
    state.gap ??= malformedResult;
    return false;
  }
  const { vulns, next_page_token: token } = value;
  const advisoryGap = collectIds(state.ids, vulns);
  state.gap ??= advisoryGap;
  if (Object.keys(value).some((key) => key !== "vulns" && key !== "next_page_token")) {
    state.gap ??= malformedResult;
  }
  if (advisoryGap === idLimit || token === undefined) return false;
  if (typeof token !== "string" || !PAGE_TOKEN.test(token) || state.tokens.has(token)) {
    state.gap ??= { status: "malformed", reason: "OSV returned an invalid continuation token" };
    return false;
  }
  if (page === MAX_PAGES) {
    state.gap ??= { status: "partial", reason: "OSV exceeded the advisory page limit" };
    return false;
  }
  state.tokens.add(token);
  state.token = token;
  return true;
}

function result({ ids, tokens, gap }: Pending): BatchAdvisoryObservation {
  if (!gap) return { ids: [...ids], complete: true };
  const status = ids.size > 0 || tokens.size > 0 ? "partial" : gap.status;
  return { ids: [...ids], complete: false, gap: { ...gap, status } };
}

/** Read positional OSV responses. Only queries that returned continuations enter the next batch. */
export async function queryDependencyAdvisoryBatch(
  batch: readonly PackageRef[],
  post: AdvisoryDeps["post"],
): Promise<BatchAdvisoryObservation[]> {
  const queries = batch.map<Pending>(({ name, version }) => ({
    target: { name, version },
    ids: new Set(),
    tokens: new Set(),
  }));
  let pending = queries;
  for (let page = 1; pending.length > 0; page++) {
    const answer = await queryPage(pending, post);
    if ("gap" in answer) {
      for (const state of pending) state.gap ??= answer.gap;
      break;
    }
    pending = pending.filter((state, index) => observePage(state, answer.results[index], page));
  }
  return queries.map(result);
}
