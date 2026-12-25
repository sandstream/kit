/**
 * Keeps kit's audit log out of commits in a checkout where only the gates are wired.
 *
 * `kit setup` adds the log to `.gitignore`. `kit agent-config` alone did not, so after the first
 * refusal `git add -A` took `.kit-audit.jsonl` along: commands and file names of one person's session.
 * It goes in git's own `info/exclude`, which holds for this clone and changes no file of the project.
 */
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

const LOG = ".kit-audit.jsonl";
const LINES = ["# kit's audit log on this machine (kit agent-config)", `${LOG}*`];

/** Adds the lines when git does not ignore the log yet. True when it wrote them. */
export async function excludeAuditLog(cwd: string): Promise<boolean> {
  const git = (...args: string[]) => execFileNoThrow("git", args, { cwd, timeout: 5_000 });
  if ((await git("check-ignore", "-q", "--", LOG)).ok) return false;
  const found = await git("rev-parse", "--git-path", "info/exclude");
  if (!found.ok || !found.stdout.trim()) return false; // no repository: nothing to commit to
  const path = resolve(cwd, found.stdout.trim());
  let before = "";
  try {
    before = readFileSync(path, "utf8");
  } catch {
    mkdirSync(dirname(path), { recursive: true });
  }
  const gap = before === "" || before.endsWith("\n") ? "" : "\n";
  appendFileSync(path, `${gap}${LINES.join("\n")}\n`);
  return true;
}
