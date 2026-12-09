/**
 * Provider-shaped keys in tracked files, for the `secrets scan` row when TruffleHog is missing.
 *
 * The Git-grep fallback looks for `api_key = "…"`-style assignments only, so an unquoted
 * `OPENAI_API_KEY=sk-proj-…` in a committed `AGENTS.md`, or a Stripe key inside a committed
 * `dist/*.js`, passed as "Git grep found no matches" while `kit security scan-staged` blocks the
 * same file. This reads tracked text files and applies kit's shared `SECRET_PATTERNS`, keeping
 * only the shapes that name one provider's credential by its prefix. The generic shapes (keyed
 * assignments, URL credentials, bearer headers) stay with the grep, which reports them unverified,
 * and so do two shapes that are public by design in client code: a JWT (Supabase's anon key) and
 * a Google `AIza` key (Firebase web config). A Stripe publishable key (`pk_`) is public too, and
 * documented example keys and placeholders are skipped (see `isDocumentedExample`). A GitHub or
 * npm token whose CRC32 checksum does not hold is not one of their tokens, so it is skipped too
 * (see `secret-token-checksum.ts`).
 *
 * The same pass runs gitleaks' rules, read as pinned data (`gitleaks-rules.ts`), for the vendors
 * kit has no pattern for. Their hits are `upstream`, by gitleaks rule id: unverified shapes from
 * another project's data, reported apart from kit's own.
 */
import { lstat } from "node:fs/promises";
import { join } from "node:path";

import { skipsBasicScan } from "./basic-scan-skip.js";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { tokenChecksum } from "./secret-token-checksum.js";
import { fallbackGitleaksRules, GITLEAKS_MAX_BYTES, gitleaksRuleHits } from "./gitleaks-rules.js";
import { locateSecretMatches, type FindingEvidence } from "./finding-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";
import { SECRET_PATTERNS, type SecretMatch } from "./utils/redactSecrets.js";

export interface ProviderSecretHit {
  file: string;
  labels: string[];
  locations: FindingEvidence[];
}

const NOT_PROVIDER_SHAPED = new Set([
  "kv-secret",
  "keyed-secret",
  "terraform-sensitive",
  "tfstate-value",
  "url-credentials",
  "url-token-userinfo",
  "url-query-token",
  "oauth-callback-code",
  "oauth-code-verifier",
  "bearer-header",
  "jwt",
  "google-api-key",
]);

const PROVIDER_PATTERNS = SECRET_PATTERNS.filter((p) => !NOT_PROVIDER_SHAPED.has(p.label));
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 20_000;
/** Lists tracked text files with at least one run long enough to hold a key; the patterns decide. */
const CANDIDATE_RUN = "[A-Za-z0-9_+/=-]{16,}";

/** A value whose last 16 characters are one repeated character is a placeholder (`sk_test_AAAA…`). */
function isRepeatPlaceholder(raw: string): boolean {
  const tail = raw.slice(-16);
  return tail.length === 16 && tail.split("").every((ch) => ch === tail[0]);
}

/**
 * AWS's documented example credentials, exact values only. Every one is printed on
 * https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html (access key ids, the
 * `ASIA` ones for temporary credentials, and their secret access keys). A key that merely ends in
 * `EXAMPLE` still counts: real access key ids are base32 and can.
 */
const AWS_DOCUMENTED_EXAMPLES = new Set([
  "AKIAIOSFODNN7EXAMPLE",
  "AKIAI44QH8DHBEXAMPLE",
  "ASIAIOSFODNN7EXAMPLE",
  "ASIAI44QH8DHBEXAMPLE",
  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
]);

const PLACEHOLDER_WORD = /your|example|sample|placeholder|xxxx|changeme|replace/i;

/**
 * Slack tokens (`xoxb-`, `xoxp-`, `xapp-`, …) carry numeric ids before the secret (Slack's
 * example user token is the prefix, three numeric ids, then the secret:
 * https://docs.slack.dev/authentication/tokens), so a value whose first segment is not digits and
 * that spells a placeholder word (`xoxb-your-bot-token`) cannot be a real token. The word rule is Slack's only: the other providers' keys are random base62
 * that could spell `your` by chance, so for them only exact documented values are skipped.
 */
function isSlackPlaceholder(raw: string): boolean {
  const [, first = "", ...rest] = raw.split("-");
  return !/^\d+$/.test(first) && PLACEHOLDER_WORD.test([first, ...rest].join("-"));
}

function isDocumentedExample(label: string, raw: string): boolean {
  if (label === "aws-access-key") return AWS_DOCUMENTED_EXAMPLES.has(raw);
  if (label === "aws-secret-key") return AWS_DOCUMENTED_EXAMPLES.has(raw.slice(-40));
  if (label === "slack-token" || label === "slack-app-token") return isSlackPlaceholder(raw);
  return false;
}

/** The labels whose tokens carry a checksum in their documented 40-character form. */
const CHECKSUMMED = new Set([
  "github-classic-pat",
  "github-oauth",
  "github-server-token",
  "npm-token",
]);

function counts(label: string, raw: string): boolean {
  if (label === "stripe-key" && raw.startsWith("pk_")) return false;
  if (CHECKSUMMED.has(label) && tokenChecksum(raw) === "invalid") return false;
  return !isRepeatPlaceholder(raw) && !isDocumentedExample(label, raw);
}

function providerSecretMatches(text: string): SecretMatch[] {
  const matches: SecretMatch[] = [];
  for (const { re, label } of PROVIDER_PATTERNS) {
    for (const m of text.matchAll(new RegExp(re.source, re.flags))) {
      if (counts(label, m[0])) matches.push({ label, offset: m.index, preview: "[REDACTED]" });
    }
  }
  return matches;
}

function providerLabels(matches: SecretMatch[]): string[] {
  return [...new Set(matches.map(({ label }) => label))].sort();
}

/** Pure: the provider-shaped labels the shared patterns find in one file's text. */
export function providerSecretLabels(text: string): string[] {
  return providerLabels(providerSecretMatches(text));
}

function providerHit(file: string, text: string): ProviderSecretHit | undefined {
  const matches = providerSecretMatches(text);
  if (!matches.length) return undefined;
  const lines = new Map<string, FindingEvidence>();
  for (const { evidence } of locateSecretMatches(file, text, matches)) {
    lines.set(`${evidence.line}:${evidence.pattern}`, evidence);
  }
  return { file, labels: providerLabels(matches), locations: [...lines.values()] };
}

async function candidateFiles(root: string): Promise<{ files: string[]; gap?: ScannerGap }> {
  const args = ["grep", "--no-color", "--no-textconv", "--no-recurse-submodules", "-I", "-l"];
  const run = await execFileNoThrow("git", [...args, "-z", "-E", "-e", CANDIDATE_RUN, "--"], {
    timeout: 20_000,
    cwd: root,
  });
  const paths = run.stdout.split("\0");
  const tail = paths.pop();
  const files = paths.filter(Boolean);
  const noMatches = run.exitCode === 1 && !run.noNumericExitStatus && !run.stdout;
  if (!tail && !run.stderr && (run.ok || noMatches)) return { files };
  return {
    files,
    gap: { status: "partial", reason: "Git grep could not list every tracked file for key shapes" },
  };
}

type TrackedContents = { text: string } | { status: "oversize" | "unreadable" };

async function readTracked(root: string, file: string): Promise<TrackedContents> {
  try {
    const path = join(root, file);
    const info = await lstat(path);
    if (!info.isFile()) return { status: "unreadable" };
    if (info.size > MAX_FILE_BYTES) return { status: "oversize" };
    const bytes = readRegularFileBytesIfPresent(path, MAX_FILE_BYTES);
    return bytes ? { text: bytes.toString("utf8") } : { status: "unreadable" };
  } catch {
    return { status: "unreadable" };
  }
}

interface Limits {
  oversize: number;
  unreadable: number;
  capped: boolean;
  /** Files read for kit's patterns but over the cap for gitleaks' rules. */
  overUpstreamCap: number;
  /** The rule data could not be read. */
  upstreamError?: string;
}

function limitGap(l: Limits): ScannerGap | undefined {
  const parts: string[] = [];
  if (l.oversize) parts.push(`${l.oversize} file(s) over ${MAX_FILE_BYTES} bytes were not read`);
  if (l.unreadable) parts.push(`${l.unreadable} candidate file(s) could not be read`);
  if (l.capped) parts.push(`only the first ${MAX_FILES} candidate files were read`);
  if (l.overUpstreamCap) {
    parts.push(
      `${l.overUpstreamCap} file(s) over ${GITLEAKS_MAX_BYTES} bytes were not checked against gitleaks' rules`,
    );
  }
  if (l.upstreamError) parts.push(`gitleaks' rule data could not be read (${l.upstreamError})`);
  return parts.length ? { status: "partial", reason: parts.join("; ") } : undefined;
}

export interface TrackedSecretScan {
  hits: ProviderSecretHit[];
  /** Files gitleaks' rules report, with the rule ids (vendors kit has no pattern for). */
  upstream: ProviderSecretHit[];
  /** The gitleaks release the rules come from, when they were read. */
  upstreamVersion?: string;
  gap?: ScannerGap;
}

/**
 * Tracked working-tree files (test and fixture paths excluded, as in the grep fallback) that hold a
 * provider-shaped key, the files gitleaks' rules report, and a gap when part of the tree was not
 * read.
 */
export async function scanTrackedProviderSecrets(root: string): Promise<TrackedSecretScan> {
  const listed = await candidateFiles(root);
  const files = listed.files.filter((f) => !skipsBasicScan(f, ""));
  const rules = fallbackGitleaksRules();
  const hits: ProviderSecretHit[] = [];
  const upstream: ProviderSecretHit[] = [];
  const limits: Limits = {
    oversize: 0,
    unreadable: 0,
    capped: files.length > MAX_FILES,
    overUpstreamCap: 0,
  };
  if (rules instanceof Error) limits.upstreamError = rules.message;
  for (const file of files.slice(0, MAX_FILES)) {
    const contents = await readTracked(root, file);
    if ("status" in contents) {
      if (contents.status === "oversize") limits.oversize++;
      else limits.unreadable++;
      continue;
    }
    const hit = providerHit(file, contents.text);
    if (hit) hits.push(hit);
    if (rules instanceof Error) continue;
    if (Buffer.byteLength(contents.text) > GITLEAKS_MAX_BYTES) {
      limits.overUpstreamCap++;
      continue;
    }
    const ids = gitleaksRuleHits(rules, file, contents.text);
    if (ids.length) upstream.push({ file, labels: ids, locations: [] });
  }
  const gap = listed.gap ?? limitGap(limits);
  return {
    hits,
    upstream,
    ...(rules instanceof Error ? {} : { upstreamVersion: rules.version }),
    ...(gap ? { gap } : {}),
  };
}
