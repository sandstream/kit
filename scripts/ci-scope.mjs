#!/usr/bin/env node
// Decide whether secondary CI runtime matrices (native Windows shards and the Node 22 engine-floor
// shards) must run for a pull request.
//
// Primary CI (`checks`, all Linux Node 26 unit test shards, `mod`, `test-growth`, `Security`,
// `Docker`, `PR hygiene`) runs on every pull request without exception, so markdown-reading tests
// (`docs/COMMANDS.md`, `AGENTS.md`, `CLAUDE.md`, `CHANGELOG.md`, `changes/*.md`, `docs/adr/*.md`)
// always execute. Only when a pull request changes exclusively prose markdown files — which cannot
// alter Windows path/ACL behavior or Node 22 vs 26 runtime API usage — do the secondary matrices
// skip. Any unreadable diff, empty diff, non-PR event, focused dispatch or non-prose file fails
// closed (`matrix=true`).
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const ROOT_PROSE_FILES = new Set([
  "AGENTS.md",
  "CHANGELOG.md",
  "CLAUDE.md",
  "CONTRIBUTING.md",
  "GEMINI.md",
  "README.md",
  "SECURITY.md",
]);

const DOCS_MD_RE = /^docs\/[A-Za-z0-9._/-]+\.md$/;
const CHANGES_MD_RE = /^changes\/[A-Za-z0-9._-]+\.md$/;
const SHA40_RE = /^[0-9a-f]{40}$/i;

/**
 * True only for repository-relative markdown prose files whose edits cannot affect platform-specific
 * execution or Node 22 vs 26 API compatibility. Executable markdown (`skills/**`, `plugins/**`,
 * `.claude/**`) is intentionally excluded and stays `false`. Pure.
 * @param {string} rawPath
 * @returns {boolean}
 */
export function isProseOnlyPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.length === 0) return false;
  const normalized = rawPath.replaceAll("\\", "/");
  if (normalized.startsWith("/") || normalized.includes("//")) return false;
  const segments = normalized.split("/");
  if (segments.some((s) => s === "" || s === "." || s === "..")) return false;
  if (ROOT_PROSE_FILES.has(normalized)) return true;
  return DOCS_MD_RE.test(normalized) || CHANGES_MD_RE.test(normalized);
}

/**
 * Whether secondary runtime matrices must run. Fails closed (`true`) on every non-PR event, focused
 * dispatch run, missing/empty file list, or non-prose path. Pure.
 * @param {{ eventName?: string, changedFiles?: readonly string[] | null, focused?: boolean }} input
 * @returns {boolean}
 */
export function needsSecondaryMatrix({ eventName, changedFiles, focused = false }) {
  if (focused || eventName !== "pull_request") return true;
  if (!Array.isArray(changedFiles) || changedFiles.length === 0) return true;
  return !changedFiles.every((file) => isProseOnlyPath(file));
}

/**
 * Read changed paths between two 40-hex commit SHAs with NUL-delimited `git diff`, returning `null`
 * on any validation or git failure so callers fail closed.
 * @param {string} base
 * @param {string} head
 * @param {string} [cwd]
 * @returns {string[] | null}
 */
export function diffChangedFiles(base, head, cwd = process.cwd()) {
  if (!SHA40_RE.test(base) || !SHA40_RE.test(head)) return null;
  try {
    const out = execFileSync("git", ["diff", "--name-only", "-z", `${base}...${head}`], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return out.split("\0").filter((entry) => entry.length > 0);
  } catch {
    return null;
  }
}

/**
 * Parse `--event`, `--base`, `--head`, `--focused` CLI flags. Pure.
 * @param {readonly string[]} argv
 */
export function parseScopeArgs(argv) {
  const out = { eventName: "", base: "", head: "", focused: false };
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i];
    const val = argv[i + 1] ?? "";
    if (flag === "--event") out.eventName = val;
    else if (flag === "--base") out.base = val;
    else if (flag === "--head") out.head = val;
    else if (flag === "--focused") out.focused = val === "true" || val === "1";
    else i -= 1;
  }
  return out;
}

/**
 * Human-readable log summary of the decision. Pure.
 * @param {{ matrix: boolean, changedFiles: string[] | null, focused: boolean, eventName: string }} s
 */
function describeReason({ matrix, changedFiles, focused, eventName }) {
  if (!matrix && changedFiles) return `prose-only pull request (${changedFiles.length} markdown file(s))`;
  if (focused) return "focused dispatch";
  if (eventName !== "pull_request") return `event=${eventName || "unknown"}`;
  if (changedFiles === null) return "diff unavailable (fail-closed)";
  if (changedFiles.length === 0) return "empty diff (fail-closed)";
  return `code or config touched (${changedFiles.length} file(s))`;
}

function main() {
  const { eventName, base, head, focused } = parseScopeArgs(process.argv.slice(2));
  const changedFiles =
    eventName === "pull_request" && !focused ? diffChangedFiles(base, head) : null;
  const matrix = needsSecondaryMatrix({ eventName, changedFiles, focused });
  const line = matrix ? "matrix=true\n" : "matrix=false\n";
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, line, "utf8");
  console.log(`ci-scope: ${line.trim()} (${describeReason({ matrix, changedFiles, focused, eventName })})`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
