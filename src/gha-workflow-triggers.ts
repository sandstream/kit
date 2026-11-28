/** The text with `#` comments removed. A `#` inside quotes or `${{ }}` is kept. */
export function stripComments(text: string): string {
  return text
    .split("\n")
    .map((line) => {
      let quote = "";
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (quote) {
          if (ch === "\\" && quote === '"') i++;
          else if (ch === quote) quote = "";
        } else if (ch === "'" || ch === '"') quote = ch;
        else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1])))
          return line.slice(0, i).trimEnd();
      }
      return line;
    })
    .join("\n");
}

const YAML_DOCUMENT_START = /^---(?=[ \t\r\n]|$)/m;
const YAML_DOCUMENT_METADATA = /^(?:\.\.\.[ \t]*|%(?:YAML|TAG)[ \t][^\r\n]*)\r?$/gm;
const EMPTY_YAML_VALUE = /^(?:null|Null|NULL|~|\{[ \t\r\n]*\}|\[[ \t\r\n]*\])$/;

/** Detect empty YAML documents before the line-based CI audit. */
export function hasCiDocumentContent(text: string): boolean {
  return stripComments(text)
    .split(YAML_DOCUMENT_START)
    .some((document) => {
      const body = document.replace(YAML_DOCUMENT_METADATA, "").trim();
      return body.length > 0 && !EMPTY_YAML_VALUE.test(body);
    });
}

const ON_KEY = /^(?:on|"on"|'on')[ \t]*:[ \t]*(.*)$/;

const unquote = (s: string) => s.trim().replace(/^['"]|['"]$/g, "");

/**
 * The keys at the top level of a one-line flow mapping: `{ a: {x: [1]}, 'b': null }` gives
 * `a`, `b`. Nested `{}`/`[]` are skipped by depth, so a nested key never counts.
 */
function flowMapKeys(map: string): string[] {
  const keys: string[] = [];
  let depth = 0;
  let token = "";
  for (const ch of map) {
    if (ch === "{" || ch === "[") {
      depth++;
      if (depth === 1) token = "";
    } else if (ch === "}" || ch === "]") depth--;
    else if (depth === 1 && ch === ":") {
      if (unquote(token)) keys.push(unquote(token));
      token = "\u0000"; // until the next top-level comma, this is a value, not a key
    } else if (depth === 1 && ch === ",") token = "";
    else if (depth === 1 && !token.startsWith("\u0000")) token += ch;
  }
  return keys;
}

/** The events named in the top-level `on:` key and their physical lines. */
export function workflowTriggerLocations(text: string): { event: string; line: number }[] {
  const lines = stripComments(text.replace(/\r\n/g, "\n")).split("\n");
  const at = lines.findIndex((l) => ON_KEY.test(l));
  if (at < 0) return [];
  const inline = ON_KEY.exec(lines[at])![1].trim();
  if (inline) return inlineTriggers(inline).map((event) => ({ event, line: at + 1 }));
  const events: { event: string; line: number }[] = [];
  let indent = -1;
  for (let index = at + 1; index < lines.length; index++) {
    const line = lines[index];
    if (!line.trim()) continue;
    const lead = line.length - line.trimStart().length;
    if (lead === 0) break;
    if (indent < 0) indent = lead;
    if (lead !== indent) continue;
    const m = /^\s*-?\s*['"]?([A-Za-z_]+)['"]?\s*:?/.exec(line);
    if (m) events.push({ event: m[1], line: index + 1 });
  }
  return events;
}

function inlineTriggers(inline: string): string[] {
  return inline.startsWith("{")
    ? flowMapKeys(inline)
    : inline
        .replace(/^\[|\]$/g, "")
        .split(",")
        .map(unquote)
        .filter(Boolean);
}

export function workflowTriggers(text: string): string[] {
  return workflowTriggerLocations(text).map(({ event }) => event);
}
