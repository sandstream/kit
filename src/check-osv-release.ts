import { scannerObject, scannerRecord, type ScannerGap } from "./check-scanner-evidence.js";

interface OsvReleaseTarget {
  ecosystem: string;
  name: string;
  version: string;
}

interface OsvReleaseOptions {
  fetch?: typeof fetch;
  endpoint?: URL;
}

interface OsvReleaseResult {
  ids: string[];
  gap?: ScannerGap;
}

const OSV_ENDPOINT = "https://api.osv.dev/v1/query";
const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/u;
const CONTINUATION_TOKEN = /^[!-~]{1,8192}$/u;
const MAX_PAGES = 8;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const DEADLINE_MS = 30_000;
export const MAX_OSV_RELEASE_IDS = 1000;

export function isOsvReleaseAdvisoryId(value: unknown): value is string {
  return typeof value === "string" && ADVISORY_ID.test(value);
}

function appendAdvisoryIds(known: Set<string>, ids: string[]): boolean {
  for (const id of ids) {
    if (known.size === MAX_OSV_RELEASE_IDS && !known.has(id)) return false;
    known.add(id);
  }
  return true;
}

async function readPage(response: Response, remainingBytes: number, signal: AbortSignal) {
  const reader = response.body?.getReader();
  if (!reader) return { body: "", bytes: 0 };
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let body = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) return { body: body + decoder.decode(), bytes };
      bytes += value.byteLength;
      if (bytes > remainingBytes) return undefined;
      body += decoder.decode(value, { stream: true });
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

function cancelBody(response: Response): void {
  void response.body?.cancel().catch(() => {});
}

/** Fetch one page within the byte budget and deadline shared by the release query. */
async function fetchAdvisoryPage(
  fetchPage: typeof fetch,
  endpoint: string,
  body: string,
  remainingBytes: number,
  signal: AbortSignal,
): Promise<{ body: string; bytes: number } | { gap: ScannerGap }> {
  signal.throwIfAborted();
  const response = await fetchPage(endpoint, {
    method: "POST",
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    signal,
    body,
  });
  if (response.redirected || response.status !== 200) {
    cancelBody(response);
    return {
      gap: {
        status: "unavailable",
        reason: response.redirected
          ? "OSV redirected the advisory request"
          : `OSV returned HTTP ${response.status}`,
      },
    };
  }
  const contentType = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    cancelBody(response);
    return { gap: { status: "malformed", reason: "OSV did not return JSON" } };
  }
  const received = await readPage(response, remainingBytes, signal);
  return (
    received ?? { gap: { status: "partial", reason: "OSV response exceeded the total byte limit" } }
  );
}

type AdvisoryPage = OsvReleaseResult & { nextPageToken?: string };

function decodeAdvisoryPage(body: string): AdvisoryPage {
  const ids: string[] = [];
  const malformed = (reason: string): AdvisoryPage => ({
    ids,
    gap: { status: "malformed", reason },
  });

  const page = scannerObject(body);
  if (!page || Object.keys(page).some((key) => key !== "vulns" && key !== "next_page_token"))
    return malformed("OSV returned an invalid advisory page");

  const { vulns, next_page_token: nextPageToken } = page;
  if (vulns !== undefined && !Array.isArray(vulns))
    return malformed("OSV returned an invalid advisory list");
  let malformedAdvisory = false;
  for (const advisory of vulns ?? []) {
    if (scannerRecord(advisory) && isOsvReleaseAdvisoryId(advisory.id)) ids.push(advisory.id);
    else malformedAdvisory = true;
  }
  if (malformedAdvisory) return malformed("OSV returned an invalid advisory record");
  if (nextPageToken === undefined) return { ids };
  if (typeof nextPageToken !== "string" || !CONTINUATION_TOKEN.test(nextPageToken))
    return malformed("OSV returned an invalid continuation token");
  return { ids, nextPageToken };
}

function safeOsvEndpoint(value: URL | undefined): string | undefined {
  const endpoint = new URL(value ?? OSV_ENDPOINT);
  if (
    endpoint.protocol === "https:" &&
    !endpoint.username &&
    !endpoint.password &&
    !endpoint.search &&
    !endpoint.hash
  ) {
    return endpoint.href;
  }
  return undefined;
}

export async function queryOsvRelease(
  target: OsvReleaseTarget,
  options: OsvReleaseOptions = {},
): Promise<OsvReleaseResult> {
  const { ecosystem, name, version } = target;
  const ids = new Set<string>();
  const seenTokens = new Set<string>();
  let pageToken: string | undefined;
  let remainingBytes = MAX_RESPONSE_BYTES;
  const gap = (status: ScannerGap["status"], reason: string): OsvReleaseResult => ({
    ids: [...ids],
    gap: { status: pageToken !== undefined || ids.size > 0 ? "partial" : status, reason },
  });

  if ([ecosystem, name, version].some((value) => !value.trim() || value.trim() !== value))
    return gap("unavailable", "OSV release identity is incomplete");

  const endpoint = safeOsvEndpoint(options.endpoint);
  if (!endpoint)
    return gap("unavailable", "OSV endpoint must use HTTPS without credentials or URL parameters");

  const fetchPage = options.fetch ?? fetch;
  const signal = AbortSignal.timeout(DEADLINE_MS);
  try {
    for (let pageIndex = 0; pageIndex < MAX_PAGES; pageIndex++) {
      const body = JSON.stringify({ package: { ecosystem, name }, version, page_token: pageToken });
      const received = await fetchAdvisoryPage(fetchPage, endpoint, body, remainingBytes, signal);
      if ("gap" in received) return gap(received.gap.status, received.gap.reason);
      remainingBytes -= received.bytes;

      const page = decodeAdvisoryPage(received.body);
      if (!appendAdvisoryIds(ids, page.ids))
        return gap("partial", "OSV response exceeded the advisory ID limit");
      if (page.gap) return gap(page.gap.status, page.gap.reason);
      if (page.nextPageToken === undefined) return { ids: [...ids] };
      if (seenTokens.has(page.nextPageToken))
        return gap("malformed", "OSV returned an invalid continuation token");
      pageToken = page.nextPageToken;
      seenTokens.add(pageToken);
    }
    return gap("partial", "OSV response exceeded the page limit");
  } catch {
    return gap(
      "unavailable",
      signal.aborted ? "OSV exceeded the advisory request deadline" : "OSV could not be queried",
    );
  }
}
