/**
 * mise-on-PATH detection + activation (#64).
 *
 * kit installs tools via mise, but their shims are only reachable as bare commands
 * if mise's shims dir is on the shell's PATH. `eval "$(mise activate)"` is fragile
 * (no-ops if mise itself isn't on PATH yet when the profile runs), so kit prefers
 * putting the shims dir directly on PATH. Pure helpers here; `kit doctor` reports the gap and
 * prints the line to add.
 *
 * `ensureMiseActivation` below is the appender and has NO production caller — it appears in
 * self-audit's unwired-code advisory. This comment used to say `kit setup --activate-mise`
 * appends the line; no such flag is read anywhere, so an operator following it got nothing
 * (before the flag floor) or a rejection (after it). Wiring it means writing to the user's
 * shell profile, which needs its own consent design, so the claim is corrected rather than
 * the feature quietly invented.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { posix } from "node:path";

// These helpers manipulate POSIX shell-profile content (`export PATH="…:$PATH"`,
// `:`-separated PATH entries). That content is always forward-slash + `:` even on
// Windows, where it runs under Git Bash / WSL — so we join with `path.posix`, not
// the platform-default `path.join` (which would emit backslashes on win32). #43.
export function miseShimsDir(home = homedir()): string {
  return posix.join(home, ".local", "share", "mise", "shims");
}

/** Is `dir` an exact entry in a `:`-separated PATH string? */
export function isDirOnPath(pathEnv: string | undefined, dir: string): boolean {
  return (pathEnv ?? "").split(":").some((p) => p === dir);
}

/** The profile line that makes mise tools resolve as bare commands. */
export function activationLine(shimsDir: string): string {
  return `export PATH="${shimsDir}:$PATH"`;
}

/** True when the profile doesn't already put the shims dir on PATH (or activate mise). */
export function profileNeedsActivation(content: string, shimsDir: string): boolean {
  return !content.includes(shimsDir) && !/mise activate/.test(content);
}

/** Append the activation line to a shell profile if absent. Returns what it did. */
export function ensureMiseActivation(profilePath: string, shimsDir: string): "added" | "already" {
  let existing = "";
  try {
    existing = readFileSync(profilePath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (!profileNeedsActivation(existing, shimsDir)) return "already";
  const block = `\n# kit: put mise's shims on PATH so its tools resolve in every shell\n${activationLine(shimsDir)}\n`;
  writeFileSync(profilePath, existing + block);
  return "added";
}
