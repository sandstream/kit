/**
 * Freeze the specific (per-language) standards gate into the baseline.
 *
 * A linter that did not run (not installed, or failed blind) produced no evidence
 * about its findings. Its absence on this machine is not a reason to drop what it
 * found before: those frozen keys are kept as they were, and reported, so a freeze on
 * a machine without ESLint does not silently unfreeze every ESLint finding.
 */
import {
  relPath,
  scanSpecific,
  specificKey,
  type SpecificScanResult,
} from "./check-standards-specific.js";
import { isOptionalLinter } from "./standards-dead-code.js";

/** A linter that did not run, and how many of its frozen keys were kept. */
export interface KeptLinter {
  id: string;
  label: string;
  kept: number;
}

export interface SpecificFreeze {
  keys: string[];
  notRun: KeptLinter[];
}

/**
 * Pure: the keys to freeze for `language`. A linter that ran contributes its current
 * findings; one that did not run keeps the entries of `previous` that are its own
 * (`<lang>/<tool id>:…`, see `specificKey`).
 */
export function specificFreezeKeys(
  cwd: string,
  scan: SpecificScanResult,
  previous: readonly string[],
): SpecificFreeze {
  const keys: string[] = [];
  const notRun: KeptLinter[] = [];
  for (const run of scan.runs) {
    if (run.didNotRun) {
      const prefix = `${scan.language}/${run.spec.id}:`;
      const kept = previous.filter((k) => k.startsWith(prefix));
      keys.push(...kept);
      // An optional linter that is not installed (knip, vulture) is not news unless it froze something.
      if (kept.length > 0 || !isOptionalLinter(run.spec.id, undefined)) {
        notRun.push({ id: run.spec.id, label: run.spec.label, kept: kept.length });
      }
      continue;
    }
    for (const f of run.findings) {
      keys.push(specificKey(scan.language, run.spec.id, { ...f, file: relPath(cwd, f.file) }));
    }
  }
  return { keys, notRun };
}

/** Run the specific linters and compute the keys to freeze (see `specificFreezeKeys`). */
export async function collectSpecificFreeze(
  cwd: string,
  language: string,
  previous: readonly string[],
  enabled?: Record<string, boolean>,
): Promise<SpecificFreeze> {
  return specificFreezeKeys(cwd, await scanSpecific(cwd, language, enabled), previous);
}
