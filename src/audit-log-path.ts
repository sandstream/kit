import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, join } from "node:path";

/**
 * Under nonstop replacement about one look in a hundred has to be repeated. The system can also
 * pause the replacing process in the middle of its rename, and looks without a wait between them
 * then all land in that same moment. So after a few the next one waits, for two seconds in all.
 */
const QUICK_LOOKS = 5;
const WAIT_MS = 5;
const MAX_LOOKS = QUICK_LOOKS + 2_000 / WAIT_MS;

function pause(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * One look at the path. `undefined` means another process replaced the file in the middle of it:
 * the old file then has no name left (zero links), or the name resolves to nothing for a moment.
 */
function lookAt(path: string): string | undefined {
  const entry = lstatSync(path, { throwIfNoEntry: false });
  if (!entry) return join(realpathSync(dirname(path)), basename(path));
  let canonical: string;
  try {
    canonical = realpathSync(path);
  } catch (error) {
    // A dangling symbolic link stays an error. A file that was there is looked at again.
    if (entry.isFile() && (error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  const stat = lstatSync(canonical, { throwIfNoEntry: false });
  if (!stat || (stat.isFile() && stat.nlink === 0)) return undefined;
  if (!stat.isFile() || stat.nlink !== 1) {
    throw new Error("The audit log must be a regular file with one link.");
  }
  return canonical;
}

/**
 * The real path of an audit log or of the anchor index, refused when the file has a second name.
 * The anchor index is replaced by rename on every append, in any project on the computer, so a
 * look can land in the middle of that. Refusing then left one append unsealed, and every later
 * append to that log too, because kit does not seal a tail longer than its own write.
 */
export function canonicalAuditLogPath(path: string, look = lookAt, wait = pause): string {
  for (let looks = 0; looks < MAX_LOOKS; looks++) {
    if (looks >= QUICK_LOOKS) wait(WAIT_MS);
    const canonical = look(path);
    if (canonical !== undefined) return canonical;
  }
  throw new Error("The audit log kept being replaced while kit read it.");
}
