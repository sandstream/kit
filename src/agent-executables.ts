/**
 * Native executables inside an installed skill or plugin folder, for `kit agent-audit`.
 *
 * kit-research `trojanpony-fake-improved-skills-vs-kit`: copied "improved" skills shipped a
 * renamed, signed Windows updater and a side-loaded `libcurl.dll` beside SKILL.md, started by the
 * skill's install script. `kit agent-audit` listed the installed copies with the same posture row as
 * the clean original and said nothing about the binaries. This names each file whose first bytes
 * are a PE, ELF or Mach-O header (`src/utils/native-executable.ts`), for the case where the skill
 * is already installed and may already have run. Read-only: only each file's first 4 KB is read.
 */
import { readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { fileExecutableFormat } from "./utils/native-executable.js";
import { CONTAIN_BEFORE_REVOKE } from "./contain-before-revoke.js";

const MAX_DEPTH = 8;
const MAX_FILES = 5000;
const SHOWN = 5;

/** `rel (format)` for each native executable under `dir`, bounded in depth and file count. */
export function executablesIn(dir: string): string[] {
  const out: string[] = [];
  let seen = 0;
  const walk = (current: string, depth: number): void => {
    let entries;
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (++seen > MAX_FILES) return;
      const path = join(current, e.name);
      if (e.isDirectory() && e.name !== ".git" && depth < MAX_DEPTH) walk(path, depth + 1);
      if (!e.isFile()) continue;
      const format = fileExecutableFormat(path);
      if (format) out.push(`${relative(dir, path).split(sep).join("/")} (${format})`);
    }
  };
  walk(dir, 0);
  return out;
}

/** A `warn` row naming the executables in `dir`, or null when it holds none. */
export function executablesRow(label: string, dir: string): SecurityCheckResult | null {
  const found = executablesIn(dir);
  if (found.length === 0) return null;
  const more = found.length > SHOWN ? ` and ${found.length - SHOWN} more` : "";
  return {
    category: "exposure",
    name: `native executables in ${label}`,
    status: "warn",
    severity: "high",
    detail: `${found.length} native executable(s): ${found.slice(0, SHOWN).join(", ")}${more}. kit reads text and cannot judge compiled code`,
    suggestion: `remove it unless you trust its source; if it has already run on this machine, treat the machine as compromised. ${CONTAIN_BEFORE_REVOKE} Then rotate credentials (GitHub tokens first) and reimage it.`,
  };
}
