/**
 * A person's home folder in text that leaves their computer, such as a signed receipt or a proof
 * bundle: `/Users/<name>`, `/home/<name>`, `C:\Users\<name>` and this process's own home. It names
 * the person and their folders, and the reader of the receipt needs neither.
 */
import { homedir } from "node:os";

// The name ends at a separator, a quote or white space. `/home` inside a longer path or a URL
// (`/srv/home/x`, `https://a.example/home/x`) is not a home folder.
const HOME_FOLDER =
  /(?<=^|file:\/\/|[^\w.~/\\-])(?:[A-Za-z]:)?(?:\/|\\{1,2})(?:Users|home)(?:\/|\\{1,2})[^\s/\\"'`:;,()<>]+/gi;

function withoutOwnHome(text: string, home: string): string {
  // A home of "/" or "C:\" would match every path.
  if (home.split(/[\\/]/).filter(Boolean).length < 2 && !/^\/root$/.test(home)) return text;
  const at = text.indexOf(home);
  if (at < 0) return text;
  const after = text[at + home.length] ?? "";
  const rest = withoutOwnHome(text.slice(at + home.length), home);
  return text.slice(0, at) + (/[\w.-]/.test(after) ? home : "~") + rest;
}

/** `text` with every home folder written as `~`. */
export function hideHomePaths(text: string, home: string = homedir()): string {
  return withoutOwnHome(text, home).replace(HOME_FOLDER, "~");
}

/** Whether any text inside `value` names a home folder. */
export function namesHomePath(value: unknown, home: string = homedir()): boolean {
  if (typeof value === "string") return hideHomePaths(value, home) !== value;
  if (value === null || typeof value !== "object") return false;
  return Object.values(value).some((inner) => namesHomePath(inner, home));
}
