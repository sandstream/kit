import { readdir, stat } from "node:fs/promises";
import { resolve, join, relative, sep } from "node:path";
import type { EvidencedSecret } from "./finding-evidence.js";
import { ArtifactIncompleteError, findArtifactSecrets, MAX_BYTES } from "./scan-build-sourcemap.js";
import { AsarScanIncompleteError, findAsarSecrets, type ArchiveSecret } from "./scan-build-asar.js";
import { BuildFileError, openBuildFile, readBuildSpan } from "./scan-build-file.js";

/**
 * Walks built-artifact directories looking for leaked credentials. The
 * typical failure mode this catches is a Next.js `NEXT_PUBLIC_` typo that
 * silently inlines a server-only secret into the client bundle.
 *
 * Intentionally narrow in scope:
 *   - only known build-output dirs (no full-repo walk — that's what
 *     scanStagedFiles + checkSecretsInCode do)
 *   - skips obvious binary extensions
 *   - bounded per-file read at 5 MiB so a giant minified blob doesn't
 *     stall the scan
 */
export interface BuildHit {
  file: string;
  findings: (EvidencedSecret | ArchiveSecret)[];
}

export interface BuildScanIssue {
  file: string;
  detail: string;
  /** A build directory that the caller requested or the default scan selected. */
  directoryScope?: true;
}

/** What the scan read, beyond its findings. */
export interface BuildScanReport {
  /** Files in the build dirs not read because of their type, counted by extension. */
  skipped: Record<string, number>;
  /** The top-level build directories selected for traversal. */
  directories?: string[];
}

export class BuildScanIncompleteError extends Error {
  constructor(
    readonly issues: BuildScanIssue[],
    readonly hits: BuildHit[],
  ) {
    super(issues[0]?.detail ?? "build scan incomplete");
    this.name = "BuildScanIncompleteError";
  }
}

const DEFAULT_BUILD_DIRS = [
  ".next",
  "dist",
  "build",
  "out",
  ".vercel/output",
  ".svelte-kit",
  ".nuxt",
  ".output",
];

const SCANNABLE_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".html",
  ".css",
  ".json",
  ".map",
  ".txt",
  ".rsc",
  ".body",
  ".env",
  ".env.local",
  ".env.production",
  ".asar",
]);

const SKIP_DIRS = new Set(["node_modules", ".git", ".pnpm-store", "cache"]);

/** Next.js server modules are deployed to the runtime, not downloaded by visitors. */
function isBrowserVisibleNextArtifact(file: string): boolean {
  const parts = file.split("/");
  const nextIndex = parts.indexOf(".next");
  if (nextIndex === -1) return true;

  const output = parts.slice(nextIndex + 1);
  if (output[0] === "static") return true;
  if (output[0] !== "server" || !["app", "pages"].includes(output[1])) return false;

  // Prerendered responses in the server tree are served as page content.
  return /\.(?:html|rsc|body|json|txt)$/.test(file);
}

const MAX_DEPTH = 8;

/** What one walk collects: files to scan, directories it could not finish, and types it skipped. */
interface WalkSink {
  out: string[];
  issues: BuildScanIssue[];
  skipped: Record<string, number>;
}

function reportPath(root: string, path: string): string {
  return relative(root, path).split(sep).join("/") || ".";
}

async function walk(dir: string, root: string, sink: WalkSink, depth = 0): Promise<void> {
  const { out, issues, skipped } = sink;
  const rel = reportPath(root, dir);
  if (depth > MAX_DEPTH) {
    issues.push({
      file: rel,
      detail: `${rel}: nested deeper than ${MAX_DEPTH} levels, not scanned`,
    });
    return;
  }
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    issues.push({
      file: rel,
      detail: `${rel}: directory could not be read`,
      ...(depth === 0 ? { directoryScope: true } : {}),
    });
    return;
  }
  for (const ent of entries) {
    if (SKIP_DIRS.has(ent.name)) continue;
    const full = join(dir, ent.name);
    if (ent.isDirectory()) {
      await walk(full, root, sink, depth + 1);
    } else if (ent.isFile()) {
      const ext = ent.name.includes(".") ? ent.name.slice(ent.name.lastIndexOf(".")) : "";
      if (!SCANNABLE_EXTS.has(ext) && !ent.name.startsWith(".env")) {
        const key = ext || "(no extension)";
        skipped[key] = (skipped[key] ?? 0) + 1;
        continue;
      }
      out.push(full);
    }
  }
}

async function scanDirectory(
  root: string,
  dirname: string,
  explicit: boolean,
  sink: WalkSink,
): Promise<string | undefined> {
  const full = resolve(root, dirname);
  const file = reportPath(root, full);
  let directory: boolean;
  try {
    directory = (await stat(full)).isDirectory();
  } catch (error) {
    const code = error instanceof Error && "code" in error ? error.code : undefined;
    if (explicit || (code !== "ENOENT" && code !== "ENOTDIR")) {
      const reason =
        code === "ENOENT"
          ? "build directory does not exist"
          : code === "ENOTDIR"
            ? "build path is not a directory"
            : "build directory could not be read";
      sink.issues.push({ file, detail: `${file}: ${reason}`, directoryScope: true });
    }
    return undefined;
  }
  if (!directory) {
    if (explicit)
      sink.issues.push({
        file,
        detail: `${file}: build path is not a directory`,
        directoryScope: true,
      });
    return undefined;
  }
  await walk(full, root, sink);
  return file;
}

type TextRead = { content: string; issue?: string };

function buildFileIssue(error: unknown): string {
  if (error instanceof BuildFileError) {
    return error.code === "not-regular"
      ? "file is not a regular file"
      : "file changed while being scanned";
  }
  return "file could not be read completely";
}

async function readTextArtifact(path: string): Promise<TextRead | "too-large"> {
  const file = await openBuildFile(path);
  let content = "";
  let issue: string | undefined;
  try {
    if (file.size > BigInt(MAX_BYTES)) return "too-large";
    const buffer = Buffer.alloc(Number(file.size));
    const { count, problem } = await readBuildSpan(file.handle, buffer, 0);
    content = buffer.toString("utf-8", 0, count);
    if (problem) {
      issue = problem === "eof" ? "file ended early" : "file could not be read completely";
    } else {
      await file.verify();
    }
  } catch (error) {
    issue = buildFileIssue(error);
  } finally {
    try {
      await file.handle.close();
    } catch {
      issue ??= "file could not be closed after reading";
    }
  }
  return { content, issue };
}

async function scanTextArtifact(
  path: string,
  rel: string,
  hits: BuildHit[],
  incomplete: BuildScanIssue[],
): Promise<void> {
  let read: TextRead | "too-large";
  try {
    read = await readTextArtifact(path);
  } catch (error) {
    incomplete.push({ file: rel, detail: `${rel}: ${buildFileIssue(error)}` });
    return;
  }
  if (read === "too-large") {
    const kind = rel.endsWith(".map") ? "source map" : "file";
    incomplete.push({ file: rel, detail: `${rel}: ${kind} exceeds 5 MiB` });
    return;
  }
  if (read.issue) incomplete.push({ file: rel, detail: `${rel}: ${read.issue}` });
  try {
    const findings = findArtifactSecrets(read.content, rel);
    if (findings.length) hits.push({ file: rel, findings });
  } catch (error) {
    if (error instanceof ArtifactIncompleteError && error.findings.length) {
      hits.push({ file: rel, findings: error.findings });
    }
    if (!read.issue) {
      incomplete.push({ file: rel, detail: `${rel}: ${(error as Error).message}` });
    }
  }
}

export async function scanBuildArtifacts(
  cwd: string = process.cwd(),
  customDirs?: string[],
  report: BuildScanReport = { skipped: {} },
): Promise<BuildHit[]> {
  const files: string[] = [];
  const incomplete: BuildScanIssue[] = [];
  const directories: string[] = [];
  report.directories = directories;

  const sink = { out: files, issues: incomplete, skipped: report.skipped };
  for (const dirname of customDirs ?? DEFAULT_BUILD_DIRS) {
    const selected = await scanDirectory(cwd, dirname, customDirs !== undefined, sink);
    if (selected !== undefined) directories.push(selected);
  }

  const hits: BuildHit[] = [];
  for (const path of files) {
    const rel = reportPath(cwd, path);
    if (!isBrowserVisibleNextArtifact(rel)) continue;
    if (rel.endsWith(".asar")) await scanAsar(path, rel, hits, incomplete);
    else await scanTextArtifact(path, rel, hits, incomplete);
  }
  if (incomplete.length) throw new BuildScanIncompleteError(incomplete, hits);
  return hits;
}

async function scanAsar(
  path: string,
  rel: string,
  hits: BuildHit[],
  incomplete: BuildScanIssue[],
): Promise<void> {
  let found: ArchiveSecret[] | "too-large";
  try {
    found = await findAsarSecrets(path, rel);
  } catch (error) {
    const detail =
      error instanceof AsarScanIncompleteError ? error.message : "file could not be read";
    if (error instanceof AsarScanIncompleteError && error.findings.length) {
      hits.push({ file: rel, findings: error.findings });
    }
    incomplete.push({ file: rel, detail: `${rel}: ${detail}` });
    return;
  }
  if (found === "too-large") incomplete.push({ file: rel, detail: `${rel}: asar exceeds 1 GiB` });
  else if (found.length > 0) hits.push({ file: rel, findings: found });
}
