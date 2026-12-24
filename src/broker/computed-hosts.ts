/**
 * kit exec-broker — a target whose host the shell works out when the command runs.
 *
 * `curl "$URL"`, `nc $(cat h) 443` and `nslookup $(cat .env).other.example` name a host that no
 * reading of the command text can know, so no signed scope can cover it. The owner decided
 * (2026-12-22, B340) that `gate-egress` denies them instead of finding no target and letting them
 * pass. Only the host counts: a variable in the path, the port, the user name or an option's value
 * leaves a host that can be read (`https://ok.example:$PORT/$ID`), and that host is checked.
 *
 * A single-quoted `'$x'` is literal to the shell but no host either, so it is denied the same way.
 */

/** Starts the name of such a target; it holds spaces, so no scope entry can ever match it. */
const PREFIX = "unknown host (computed when the command runs: ";

/** The host part of a target word: no scheme, user, port or path. A bracketed host is kept whole. */
function hostPart(word: string): string {
  const authority = word.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/[/?#].*$/s, "");
  const host = authority.slice(authority.lastIndexOf("@") + 1);
  return host.startsWith("[") ? host : host.replace(/:(?!-).*$/s, "");
}

/** A target word's host when the shell computes it, named for the denial; else null. */
export function computedHost(word: string): string | null {
  // `$(…)`, `${…:-x}` and backticks may hold `@`, `:` or `/`: a word that opens with one is unknown.
  const text = word.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const unknown = /^(?:\$[({]|`)/.test(text) ? !/^\$\{\w+\}[^@]*@/.test(text) : false;
  const computed = unknown || /\$[\w({@*#?!-]|`/.test(hostPart(word));
  return computed ? `${PREFIX}${word.slice(0, 80)})` : null;
}

/** Whether an entry of a host set is a computed target and not a host. */
export const isComputedHost = (host: string): boolean => host.startsWith(PREFIX);

/** The host a URL word names when only its port, path or user is computed; else "". */
export function hostBesideComputed(word: string): string {
  return /^https?:\/\//i.test(word) && /[$`]/.test(word) ? hostPart(word) : "";
}
