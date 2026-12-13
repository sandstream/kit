/**
 * Changes to the user-level agent files since kit last saw them.
 *
 * kit-research `theo-t3-ten-videos-vs-kit`: skills in `~/.claude/skills` are often synced to every
 * machine by a script nobody reads, or rewritten by an agent, and no repository history records
 * the change. `kit agent-audit` scans their content; this records a sha256 per file in
 * `~/.kit/user-surfaces.json` and reports added, changed and removed files until a person accepts
 * them with `kit agent-audit --accept-user-surfaces`. The baseline lives under `~/.kit`, which the
 * gates refuse to let an agent's own tools write (trail-guard).
 *
 * The first run records the baseline and says so. In read-only mode nothing is written.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { codexHome, userSurfaceFiles } from "./agent-audit-user.js";
import { userHookDigests } from "./agent-audit-user-hooks.js";
import type { SecurityCheckResult } from "./security-types.js";
import { readInstructionFile } from "./instruction-scan.js";
import { reportedFindingLabels, validatedFindingFile } from "./reported-source-evidence.js";

const NAME = "user-level agent files since last accepted";
const ACCEPT = "kit agent-audit --accept-user-surfaces";

export function baselinePath(home: string): string {
  return join(home, ".kit", "user-surfaces.json");
}

/**
 * sha256 per user-level agent file, keyed by how it is shown (`~/.claude/skills/…`), and of the hooks
 * in each user-level hook file (`~/.claude/settings.json`, Codex's `hooks.json`).
 */
function surfaceDigests(home: string, env: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of userSurfaceFiles(home, env)) {
    const body = readInstructionFile(f.abs);
    if (body !== null) out[f.shown] = createHash("sha256").update(body).digest("hex");
  }
  // The user-level hook files, by their hooks only: a new or changed hook is a change.
  return { ...out, ...userHookDigests(home, codexHome(home, env)) };
}

function readBaseline(home: string): Record<string, string> | null {
  try {
    const parsed = JSON.parse(readFileSync(baselinePath(home), "utf-8")) as {
      files?: Record<string, string>;
    };
    return parsed.files && typeof parsed.files === "object" ? parsed.files : null;
  } catch {
    return null;
  }
}

function writeBaseline(home: string, files: Record<string, string>): void {
  const path = baselinePath(home);
  mkdirSync(dirname(path), { recursive: true });
  const body = JSON.stringify({ version: 1, files }, null, 2) + "\n";
  writeFileSync(path, body, { encoding: "utf-8", mode: 0o600 });
}

export interface SurfaceDrift {
  added: string[];
  changed: string[];
  removed: string[];
}

/** What differs between a baseline and the current digests. Pure. */
export function diffSurfaces(
  before: Record<string, string>,
  now: Record<string, string>,
): SurfaceDrift {
  const keys = (o: Record<string, string>) => Object.keys(o).sort();
  return {
    added: keys(now).filter((k) => !(k in before)),
    changed: keys(now).filter((k) => k in before && before[k] !== now[k]),
    removed: keys(before).filter((k) => !(k in now)),
  };
}

function surfaceAlias(path: string): string | undefined {
  if (path.includes("\\")) return undefined;
  const [root, ...parts] = path.split("/");
  if (root !== "~" && root !== "$CODEX_HOME") return undefined;
  if (parts.length === 0 || parts.some((part) => !part || part === "." || part === "..")) {
    return undefined;
  }
  return validatedFindingFile(path);
}

const DRIFT_KINDS = ["changed", "added", "removed"] as const;

function surfaceChanges(drift: SurfaceDrift) {
  return DRIFT_KINDS.flatMap((kind) =>
    drift[kind].map((path) => ({ kind, file: surfaceAlias(path) })),
  );
}

function listed(changes: ReturnType<typeof surfaceChanges>): string {
  const all = changes.map(({ kind, file }) => `${kind} ${file ?? "unverified path"}`);
  const more = all.length > 8 ? ` and ${all.length - 8} more` : "";
  return all.slice(0, 8).join("; ") + more;
}

/**
 * The drift row. `record` allows writing the first baseline (false in read-only mode). Never
 * updates an existing baseline: only a person accepting does.
 */
export function userSurfaceDriftRows(
  home: string,
  env: Record<string, unknown>,
  record: boolean,
): SecurityCheckResult[] {
  const now = surfaceDigests(home, env);
  const before = readBaseline(home);
  const base = { category: "exposure", name: NAME } as const;
  if (before === null) {
    if (Object.keys(now).length === 0) return [];
    if (!record) {
      return [
        { ...base, status: "skip", detail: "no baseline yet, and read-only mode writes none" },
      ];
    }
    writeBaseline(home, now);
    return [
      {
        ...base,
        status: "pass",
        detail: `baseline recorded for ${Object.keys(now).length} user-level agent file(s); later changes are reported until \`${ACCEPT}\``,
      },
    ];
  }
  const changes = surfaceChanges(diffSurfaces(before, now));
  const n = changes.length;
  if (n === 0) {
    return [{ ...base, status: "pass", detail: `${Object.keys(now).length} file(s) unchanged` }];
  }
  return [
    {
      ...base,
      status: "warn",
      severity: "medium",
      hasFindings: true,
      expectedReportedFindingCount: n,
      findingSources: changes.map(({ file, kind }) => ({
        severity: "medium",
        evidence: reportedFindingLabels(file ?? "", `user-surface-${kind}`),
      })),
      detail: `${n} user-level agent file(s) differ from the accepted baseline, loaded into every session on this machine: ${listed(changes)}`,
      suggestion: `read them; if you made or expected these changes, run \`${ACCEPT}\` yourself`,
    },
  ];
}

/** Record the current files as accepted. Returns how many. */
export function acceptUserSurfaces(home: string, env: Record<string, unknown>): number {
  const now = surfaceDigests(home, env);
  writeBaseline(home, now);
  return Object.keys(now).length;
}
