import { catchAuditSource } from "./self-audit-annotations.js";
import type { SecretMatch } from "./utils/redactSecrets.js";

// A diagnostic port in an inline Markdown example. Check the entire assignment, including
// the closing backtick. A different flag or a value with a suffix remains a finding.
function portExample(text: string, offset: number): boolean {
  const match = /^`([A-Z0-9_]+)=--remote-debugging-port=([1-9]\d{0,4})`/.exec(
    text.slice(Math.max(0, offset - 1), offset + 96),
  );
  return match?.[1] === "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS" && Number(match[2]) <= 65535;
}

// The generic quoted-value rule can pair the END of a URL fragment with the START of
// the next string. Only accept a variable between them, never an inline credential.
function queryExpression(text: string, offset: number): boolean {
  const prefix = text.slice(Math.max(0, offset - 256), offset);
  const quote = /(["'])\/[\w./-]*\?$/.exec(prefix)?.[1];
  if (!quote) return false;
  const query =
    /^token=(["'])[ \t]*\+[ \t]*(?:encodeURIComponent\([A-Za-z_$][\w$]*\)|[A-Za-z_$][\w$]*)[ \t]*(?:\+[ \t]*\1&|,[ \t]*\{[ \t]*(?:cache|method|mode):[ \t]*\1)/.exec(
      text.slice(offset, offset + 256),
    );
  return query?.[1] === quote;
}

function storageUse(before: string, after: string): boolean {
  const call = /(?:^|[\s=({])(?:local|session)Storage\.(getItem|setItem|removeItem)\([ \t]*$/.exec(
    before,
  );
  if (!call) return false;
  return call[1] === "setItem" ? /^[ \t]*,/.test(after) : /^[ \t]*\)/.test(after);
}

function storageReference(text: string, structure: string, key: string, index: number) {
  // A method call quoted in a comment or a string is not a storage access.
  if (structure[index] !== key[0]) return "other";
  const before =
    structure
      .slice(Math.max(0, index - 160), index)
      .split("\n")
      .at(-1) ?? "";
  const after = text.slice(index + key.length, index + key.length + 96);
  if (
    /^[ \t]*const[ \t]+$/.test(before) &&
    /^[ \t]*=[ \t]*(["'])[a-z]+(?:-[a-z]+)+\1[ \t]*;/.test(after)
  )
    return "label";
  return storageUse(before, after) ? "use" : "other";
}

// Index references once per script. A label must be a declared constant that the script
// uses only as the first argument of a Web Storage method. An unknown use rules it out.
function storageLabels(text: string): Set<number> {
  const { structure } = catchAuditSource(text);
  const declared = new Map<string, number>();
  const used = new Set<string>();
  const other = new Set<string>();
  for (const { 0: key, index } of text.matchAll(/\b[A-Z][A-Z_]{0,59}_KEY\b/g)) {
    if (/(?:^|_)(?:API|AUTH|SECRET|ACCESS|PRIVATE|SIGNING|ENCRYPTION|TOKEN)_/.test(key)) continue;
    const ref = storageReference(text, structure, key, index);
    if (ref === "label" && !declared.has(key)) {
      declared.set(key, index);
    } else if (ref === "use") {
      used.add(key);
    } else {
      other.add(key);
    }
  }
  const offsets = new Set<number>();
  for (const [key, index] of declared) {
    if (used.has(key) && !other.has(key)) offsets.add(index);
  }
  return offsets;
}

/** Keep all original evidence. A single unexplained match keeps the file critical. */
export function onlyBrowserLiterals(
  file: string,
  text: string,
  matches: readonly SecretMatch[],
): boolean {
  if (/\.md$/i.test(file)) {
    return matches.every(({ label, offset }) => label === "kv-secret" && portExample(text, offset));
  }
  if (!/\.(?:[cm]?js|ts)$/i.test(file)) return false;
  const storage = storageLabels(text);
  return matches.every(
    ({ label, offset }) =>
      label === "keyed-secret" && (storage.has(offset) || queryExpression(text, offset)),
  );
}
