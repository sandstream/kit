import { lstatSync } from "node:fs";
import { resolve } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

const unavailableRequirements: ScannerGap = {
  status: "unavailable",
  reason: "requirements.txt could not be read safely. Its pins were not checked",
};

/** Observe the selected local file before reading any bytes used to report pins. */
export function readPinnedRequirements(root: string): { text?: string; gap?: ScannerGap } {
  const path = resolve(root, "requirements.txt");
  let bytes: Buffer | null;
  try {
    const observed = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (!observed) return {};
    if (!observed.isFile()) return { gap: unavailableRequirements };
    bytes = readRegularFileBytesIfPresent(path, undefined, observed);
  } catch {
    return { gap: unavailableRequirements };
  }
  if (!bytes) return { gap: unavailableRequirements };
  try {
    return { text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes) };
  } catch {
    return {
      gap: {
        status: "malformed",
        reason: "requirements.txt is not valid UTF-8. Its pins were not checked",
      },
    };
  }
}

/**
 * Which `requirements.txt` lines are NOT pinned to one exact version. Pure.
 *
 * A line is pinned only when it names one exact version: `name==1.2.3` or `name===1.2.3`,
 * optionally with extras (`name[x]==1`) and an environment marker (`; python_version<"4"`).
 * Everything else is unpinned, including the forms an operator-only test misses: a bare
 * `fastapi` (no version at all), `fastapi<1`, `fastapi==1.*`, and a direct URL reference
 * `fastapi @ https://…`, which is whatever that URL serves today.
 *
 * Option lines (`-r`, `-c`, `-e`, `--hash`, `--index-url`, …) are not requirement specs
 * and are skipped. That includes `-e <vcs-url>`, which can move: a declared limit, not a
 * verdict on it.
 */
const PINNED = /^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[^\s,;*<>=!~]+\s*(;.*)?$/;

function requirementRows(content: string): { text: string; line: number }[] {
  const rows: { text: string; line: number }[] = [];
  for (const [index, raw] of content.split(/\r?\n/).entries()) {
    const text = raw
      .replace(/\s+#.*$/, "")
      .replace(/\\$/, "")
      .trim();
    if (text && !text.startsWith("#") && !text.startsWith("-")) {
      rows.push({ text, line: index + 1 });
    }
  }
  return rows;
}

/** The requirement lines of a requirements file: comments, continuations and option lines dropped. */
export function requirementLines(content: string): string[] {
  return requirementRows(content).map(({ text }) => text);
}

export function isPinnedRequirement(line: string): boolean {
  return PINNED.test(line);
}

export interface RequirementSpec {
  name: string;
  /** The version specifier with extras and marker removed (`>=1.2,<2`), empty for a bare name. */
  spec: string;
  /** A direct reference (`name @ https://…`): no specifier to check a lock against. */
  url: boolean;
}

const REQUIREMENT = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*?)\s*(?:;.*)?$/;

export function parseRequirement(line: string): RequirementSpec {
  const m = REQUIREMENT.exec(line);
  const name = m?.[1] ?? line.split(/[\s<>=!~;@[]/)[0];
  const spec = m?.[2] ?? "";
  return { name, spec: spec.replace(/\s+/g, ""), url: !m || spec.startsWith("@") };
}

export function unpinnedRequirements(content: string): { name: string; line: number }[] {
  return requirementRows(content)
    .filter(({ text }) => !isPinnedRequirement(text))
    .map(({ text, line }) => ({ name: text.split(/[\s<>=!~;@[]/)[0], line }));
}
