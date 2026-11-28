/**
 * Firebase security rules, read statically: `kit check` row `firebase security rules`.
 *
 * Firestore and Cloud Storage decide who reads and writes in a rules file that ships with the
 * app. The common hole in a fast-built app is a rule left open: `allow read, write: if true;`, or
 * an `allow` with no condition, which grants the methods to anyone holding the public config. A
 * quieter one is `if request.auth != null` on a wildcard match, which lets every signed-in user
 * read every document.
 *
 * Files read: `firestore.rules` and `storage.rules` at the project root, and every `rules` path
 * that `firebase.json` names under `firestore` or `storage` (object or array form). A named path
 * outside the project is not read. Only the project root is looked at; Realtime Database rules
 * (`database.rules.json`) are not read. The parser and its limits are in `firebase-rules-parse.ts`.
 */

import { realpathSync } from "node:fs";
import { lstat } from "node:fs/promises";
import { isAbsolute, join, normalize, relative, resolve, sep } from "node:path";

import type { SecurityCheckResult } from "./check-security.js";
import { sanitizeDisplayText } from "./display-text.js";
import {
  reportedSourcePosition,
  type FindingSeverity,
  type FindingSource,
} from "./reported-source-evidence.js";
import {
  documentSegments,
  isOpenCondition,
  isSignedInOnly,
  isWildcardMatch,
  parseRules,
  type AllowRule,
} from "./firebase-rules-parse.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

const NAME = "firebase security rules";
const BASE = { category: "exposure", name: NAME } as const;
const MAX_SOURCE_BYTES = 1024 * 1024;
const DEFAULT_FILES = ["firestore.rules", "storage.rules"];
const WRITE_METHODS = new Set(["write", "create", "update", "delete"]);

interface RulesFile {
  file: string;
  text: string;
}

interface Located {
  files: string[];
  declared: Set<string>;
  gaps: SourceGap[];
}

type SourceGap = { status: "missing" | "unavailable" | "malformed"; detail: string };

type SourceRead =
  | { status: "read"; bytes: Buffer; physical: string }
  | { status: "missing" | "unavailable" | "oversize" };

/** The `rules` paths of one `firestore` or `storage` entry, in object or array form. */
function rulesPaths(entry: unknown, section: string, gaps: SourceGap[]): string[] {
  if (entry === undefined) return [];
  const paths: string[] = [];
  for (const item of Array.isArray(entry) ? entry : [entry]) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      gaps.push({ status: "malformed", detail: `firebase.json has an invalid ${section} entry` });
      continue;
    }
    if (!Object.hasOwn(item, "rules")) continue;
    const { rules } = item as { rules: unknown };
    if (typeof rules === "string" && rules.length > 0) paths.push(rules);
    else
      gaps.push({
        status: "malformed",
        detail: `firebase.json has an invalid ${section} rules path`,
      });
  }
  return paths;
}

/** A path from firebase.json, relative to the root; null when it leaves the project. */
function insideRoot(root: string, named: string): string | null {
  const rel = relative(root, resolve(root, named));
  if (rel === "" || rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) return null;
  return normalize(rel);
}

async function readSource(root: string, file: string): Promise<SourceRead> {
  const path = join(root, file);
  try {
    const expected = await lstat(path, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
    });
    if (!expected) return { status: "missing" };
    if (!expected.isFile()) return { status: "unavailable" };
    if (expected.size > BigInt(MAX_SOURCE_BYTES)) return { status: "oversize" };
    const physical = realpathSync.native(path);
    if (insideRoot(realpathSync.native(root), physical) === null) return { status: "unavailable" };
    const bytes = readRegularFileBytesIfPresent(physical, MAX_SOURCE_BYTES, expected);
    if (bytes && relative(physical, realpathSync.native(path)) === "")
      return { status: "read", bytes, physical };
  } catch {
    // A failure after observing the entry means the input could not be verified.
  }
  return { status: "unavailable" };
}

function unavailableSource(file: string, status: "unavailable" | "oversize"): SourceGap {
  const label = sanitizeDisplayText(file);
  return {
    status: "unavailable",
    detail:
      status === "oversize"
        ? `${label} is larger than ${MAX_SOURCE_BYTES} bytes`
        : `${label} could not be read`,
  };
}

async function namedByFirebaseJson(root: string, gaps: SourceGap[]): Promise<string[]> {
  const read = await readSource(root, "firebase.json");
  if (read.status !== "read") {
    if (read.status !== "missing") gaps.push(unavailableSource("firebase.json", read.status));
    return [];
  }
  const parsed = parseJsonObject(read.bytes, MAX_SOURCE_BYTES);
  if ("issues" in parsed) {
    const reason = parsed.issues[0].message;
    gaps.push({ status: "malformed", detail: `firebase.json could not be parsed. ${reason}` });
    return [];
  }
  const named = [
    ...rulesPaths(parsed.value.firestore, "firestore", gaps),
    ...rulesPaths(parsed.value.storage, "storage", gaps),
  ];
  const out: string[] = [];
  for (const n of named) {
    const rel = insideRoot(root, n);
    if (rel === null) {
      gaps.push({
        status: "unavailable",
        detail: `firebase.json names ${sanitizeDisplayText(n)}, outside the project; not read`,
      });
    } else out.push(rel);
  }
  return out;
}

export async function locateRulesFiles(root: string): Promise<Located> {
  const gaps: SourceGap[] = [];
  const declared = new Set(await namedByFirebaseJson(root, gaps));
  const files = [...new Set([...DEFAULT_FILES, ...declared])];
  return { files, declared, gaps };
}

/** The match path as a reader knows it, below the service root. */
function shortPath(path: string): string {
  return `/${documentSegments(path).join("/")}`;
}

function describe(file: string, a: AllowRule): string {
  const cond = a.condition === null ? "with no condition" : `if ${a.condition}`;
  return `${file}:${a.line} allow ${a.methods.join(", ")} ${cond} on ${shortPath(a.path)}`;
}

interface RuleFinding {
  detail: string;
  source: FindingSource;
}

interface RulesFindings {
  open: RuleFinding[];
  signedIn: RuleFinding[];
  incomplete: string[];
}

function ruleFinding(
  file: string,
  rule: AllowRule,
  severity: FindingSeverity,
  pattern: string,
): RuleFinding {
  return {
    detail: describe(file, rule),
    source: {
      severity,
      evidence: reportedSourcePosition(file.replaceAll(sep, "/"), rule.line, pattern),
    },
  };
}

function evaluateRules(sources: RulesFile[]): RulesFindings {
  const found: RulesFindings = { open: [], signedIn: [], incomplete: [] };
  for (const { file, text } of sources) {
    const parsed = parseRules(text);
    if (parsed.incomplete) found.incomplete.push(`${file} (${parsed.incomplete})`);
    for (const a of parsed.allows) {
      if (isOpenCondition(a.condition)) {
        const severity = a.methods.some((m) => WRITE_METHODS.has(m)) ? "critical" : "high";
        found.open.push(ruleFinding(file, a, severity, "firebase-public-allow"));
      } else if (isSignedInOnly(a.condition) && isWildcardMatch(a.path)) {
        found.signedIn.push(ruleFinding(file, a, "medium", "firebase-signed-in-wildcard"));
      }
    }
  }
  return found;
}

const OPEN_FIX =
  "Replace `if true` and condition-less `allow` statements with a condition on the caller, such as `request.auth.uid == userId`, scoped to the document's owner. Run `kit check --category security` again after the change.";
const SIGNED_IN_FIX =
  "`request.auth != null` on a wildcard match lets every signed-in user read every document. Match each collection by name and compare `request.auth.uid` with the document's owner.";
const LIMITS =
  "conditions are compared as text; functions and `||` are not evaluated, and an empty list is not proof the rules are safe";

function findingsDetail(findings: RuleFinding[]): string {
  return findings.map(({ detail }) => detail).join("; ");
}

function verdict(found: RulesFindings, count: string): SecurityCheckResult {
  if (found.open.length) {
    const also = found.signedIn.length ? `; signed-in only: ${findingsDetail(found.signedIn)}` : "";
    return {
      ...BASE,
      status: "fail",
      severity: found.open.some(({ source }) => source.severity === "critical")
        ? "critical"
        : "high",
      hasFindings: true,
      expectedLocatedFindingCount: found.open.length + found.signedIn.length,
      findingSources: [...found.open, ...found.signedIn].map(({ source }) => source),
      detail: `${found.open.length} rule(s) open to everyone in ${count}: ${findingsDetail(found.open)}${also}`,
      suggestion: OPEN_FIX,
    };
  }
  if (found.signedIn.length) {
    return {
      ...BASE,
      status: "warn",
      severity: "medium",
      hasFindings: true,
      expectedLocatedFindingCount: found.signedIn.length,
      findingSources: found.signedIn.map(({ source }) => source),
      detail: `${found.signedIn.length} wildcard rule(s) need only a signed-in user in ${count}: ${findingsDetail(found.signedIn)}`,
      suggestion: SIGNED_IN_FIX,
    };
  }
  return {
    ...BASE,
    status: "pass",
    detail: `no open or signed-in-only wildcard rule in ${count} (${LIMITS})`,
  };
}

function unreadStatus(gaps: SourceGap[]): SourceGap["status"] {
  if (gaps.some(({ status }) => status === "malformed")) return "malformed";
  if (gaps.some(({ status }) => status === "unavailable")) return "unavailable";
  return "missing";
}

function withGaps(
  result: SecurityCheckResult,
  gaps: SourceGap[],
  readRules: boolean,
): SecurityCheckResult {
  if (gaps.length === 0)
    return { ...result, evidenceStatus: result.hasFindings ? "complete" : "complete-empty" };
  const evidenceStatus = readRules ? "partial" : unreadStatus(gaps);
  const scan = { scanIncomplete: true, evidenceStatus } as const;
  const note = `scan incomplete: ${gaps.map(({ detail }) => detail).join("; ")}`;
  if (result.status === "fail") {
    return { ...result, ...scan, detail: `${result.detail}; ${note}` };
  }
  const detail = result.status === "pass" ? note : `${result.detail}; ${note}`;
  return { ...result, ...scan, status: "warn", didNotRun: true, detail };
}

async function readAll(root: string, { files, declared, gaps }: Located): Promise<RulesFile[]> {
  const sources = new Map<string, RulesFile>();
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  for (const file of files) {
    const read = await readSource(root, file);
    if (read.status === "read") {
      if (sources.has(read.physical)) continue;
      try {
        const text = decoder.decode(read.bytes);
        sources.set(read.physical, { file, text });
      } catch {
        gaps.push({
          status: "malformed",
          detail: `${sanitizeDisplayText(file)} is not valid UTF-8`,
        });
      }
    } else if (read.status !== "missing") {
      gaps.push(unavailableSource(file, read.status));
    } else if (declared.has(file)) {
      gaps.push({
        status: "missing",
        detail: `firebase.json names ${sanitizeDisplayText(file)}, not found`,
      });
    }
  }
  return [...sources.values()];
}

export async function checkFirebaseRules(root: string): Promise<SecurityCheckResult> {
  const located = await locateRulesFiles(root);
  const sources = await readAll(root, located);
  const { gaps } = located;
  if (sources.length === 0 && gaps.length === 0) {
    return {
      ...BASE,
      status: "skip",
      evidenceStatus: "missing",
      detail:
        "no Firebase rules files (firestore.rules, storage.rules, or rules named by firebase.json), nothing to read",
    };
  }
  const found = evaluateRules(sources);
  const count = `${sources.length} rules file${sources.length === 1 ? "" : "s"}`;
  for (const file of found.incomplete)
    gaps.push({
      status: "malformed",
      detail: `could not finish reading ${sanitizeDisplayText(file)}`,
    });
  return withGaps(verdict(found, count), gaps, sources.length > 0);
}
