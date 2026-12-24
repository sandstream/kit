/**
 * The version of a Python package the project pins, for the cooling waiver.
 *
 * `kit triage pip` knew only what is installed in the interpreter it runs, so in a project that
 * installs into its own environment (`uv`, `poetry`, a virtualenv) it said "no current version
 * known", and a security patch waited out the full cooling period (kit-research
 * `nadella-fire-physics-vs-kit`, B338).
 *
 * Read, in this order, from the project folder: `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`,
 * then every `requirements*.lock` and `requirements*.txt`, where only an exact `==` pin counts. The
 * first file that pins the package decides. A file that pins it to two versions (one per platform or
 * Python version) does not say which is in use, so it gives none. No file is run, a symlink is not
 * followed, and a file that cannot be read is skipped.
 *
 * The caller treats the answer as it treats an installed copy (`src/triage-current-version.ts`): the
 * registry must have published the version, and it feeds the waiver only. A line anyone can add to
 * `requirements.txt` never lets that same version skip the cooling period.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { isPinnedRequirement, parseRequirement, requirementLines } from "./pinned-requirements.js";
import { lockfilePins } from "./python-lockfile-cover.js";
import { readRegularFileIfPresent } from "./upstream-safe-read.js";

const LOCKS = ["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"];

/** The files this reads, as the cooling line names them. */
export const PYTHON_PIN_FILES = `${LOCKS.join(", ")} and requirements files`;

const normalize = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, "-");

function requirementsFiles(cwd: string): string[] {
  try {
    return readdirSync(cwd)
      .filter((f) => /^requirements[\w.-]*\.(?:lock|txt)$/i.test(f))
      .sort(
        (a, b) => Number(b.endsWith(".lock")) - Number(a.endsWith(".lock")) || (a < b ? -1 : 1),
      );
  } catch {
    return [];
  }
}

function versionsIn(file: string, text: string, name: string): string[] {
  if (LOCKS.includes(file)) {
    const pins = lockfilePins(file, text);
    return typeof pins === "string" ? [] : (pins.get(name) ?? []);
  }
  return requirementLines(text)
    .filter(isPinnedRequirement)
    .map(parseRequirement)
    .filter((r) => normalize(r.name) === name)
    .map((r) => r.spec.replace(/^===?/, ""));
}

/** The version `name` is pinned to in `cwd`, and the file that says so. */
export function pythonPin(cwd: string, name: string): { version: string; file: string } | null {
  const wanted = normalize(name);
  for (const file of [...LOCKS, ...requirementsFiles(cwd)]) {
    let text: string | null;
    try {
      text = readRegularFileIfPresent(join(cwd, file));
    } catch {
      continue; // a symlink, too large, or changed while it was read
    }
    const versions = [...new Set(text === null ? [] : versionsIn(file, text, wanted))];
    if (versions.length === 1) return { version: versions[0]!, file };
    if (versions.length > 1) return null;
  }
  return null;
}
