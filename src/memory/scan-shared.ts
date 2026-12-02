/**
 * kit memory — injection scan over the git-tracked shared tier.
 *
 * `.kit/shared/memory.jsonl` is team text that arrives by `git pull` and is read back to agents
 * by `kit memory area`, `search`, `context` and the session-start brief. The private store's
 * scan (scan.ts) reads SQLite only, so a poisoned shared decision passed `kit memory scan
 * --injection` with "no injection patterns found" (kit-research mnem-vs-kit, E2). This reads
 * every text field of each entry, and the area names and globs of `.kit/shared/clusters.json`,
 * and returns findings in the scan's own shape, each `sample` naming the file and entry.
 * Kept apart from scan.ts so `kit check`'s import of the store scan stays as it was.
 */
import { basename, join } from "node:path";
import { sanitizeDisplayText } from "../display-text.js";
import { readClusters } from "./clusters.js";
import { findInjection } from "./injection.js";
import type { ScanFinding } from "./scan.js";
import { readShared } from "./shared.js";

type Cells = { location: string; fields: Record<string, unknown> };

function sharedCells(root: string): Cells[] {
  const memory = join(".kit", "shared", "memory.jsonl");
  const cells: Cells[] = readShared(root).map((e) => ({
    location: `${memory}#${sanitizeDisplayText(String(e.id))}`,
    fields: {
      area: e.area,
      kind: e.kind,
      title: e.title,
      body: e.body,
      refs: Array.isArray(e.refs) ? e.refs.join("\n") : e.refs,
    },
  }));
  const clusters = join(".kit", "shared", "clusters.json");
  for (const [area, globs] of Object.entries(readClusters(root))) {
    cells.push({
      location: `${clusters}#${sanitizeDisplayText(area)}`,
      fields: { area, globs: globs.join("\n") },
    });
  }
  return cells;
}

/** Findings deduped by (label, preview), high confidence first, like the store scan. */
export function scanSharedForInjection(root: string): ScanFinding[] {
  const byKey = new Map<string, ScanFinding>();
  const project = sanitizeDisplayText(basename(root));
  for (const { location, fields } of sharedCells(root)) {
    for (const [field, value] of Object.entries(fields)) {
      if (typeof value !== "string" || !value) continue;
      for (const f of findInjection(value)) {
        const key = `${f.label} ${f.preview}`;
        const found = byKey.get(key);
        if (found) found.count++;
        else
          byKey.set(key, {
            ...f,
            count: 1,
            sample: `${location}.${field}`,
            projects: [project],
          });
      }
    }
  }
  return [...byKey.values()].sort((a, b) =>
    a.confidence === b.confidence ? b.count - a.count : a.confidence === "high" ? -1 : 1,
  );
}
