/**
 * Symlink-aware fs-write check — the IMPURE companion to the pure `decisions.checkFsWrite`.
 *
 * `checkFsWrite` is a pure string/traversal gate and, by design, cannot follow symlinks: a
 * symlink INSIDE the signed root that points outside would pass the string check yet write
 * outside. This closes that hole by resolving real paths at the actual filesystem. It lives in
 * its own module (not in the pure `decisions.ts`) so BOTH the exec-broker runtime (`broker.ts`)
 * and the PreToolUse `gate-fs` (`commands/gate.ts`) call ONE source of truth — the enforcement
 * point must never be weaker than the broker it mirrors.
 *
 * Realpath the nearest EXISTING ancestor of the resolved target and confirm it is the real root
 * or strictly under it. The not-yet-existing tail cannot contain symlinks (nothing is there to
 * be one). Any fs/realpath error → fail-closed deny.
 */
import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";

/**
 * Resolve `abs` by realpathing its deepest existing (or dangling-symlink) prefix and
 * re-attaching the not-yet-existing tail. Using `lstatSync` ensures a dangling symlink
 * is NOT stepped past: `realpathSync` on a dangling symlink throws ENOENT (fail-closed).
 */
function realpathWithTail(abs: string): string {
  const tail: string[] = [];
  let cur = abs;
  for (;;) {
    try {
      lstatSync(cur);
      break;
    } catch {
      const parent = dirname(cur);
      if (parent === cur) break;
      tail.push(basename(cur));
      cur = parent;
    }
  }
  const realBase = realpathSync(cur);
  return tail.length === 0 ? realBase : join(realBase, ...tail.reverse());
}

export function checkFsWriteRealpath(
  path: string,
  projectRoot: string,
): { ok: boolean; reason?: string } {
  try {
    const absRoot = resolve(projectRoot);
    const root = realpathWithTail(absRoot);
    const target = realpathWithTail(resolve(absRoot, path));
    if (target === root || target.startsWith(root + sep)) return { ok: true };
    return { ok: false, reason: `fs-write: real path ${target} escapes root ${root}` };
  } catch {
    return { ok: false, reason: "fs-write: realpath check failed (fail-closed)" };
  }
}
