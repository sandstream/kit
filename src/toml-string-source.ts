import { parse } from "smol-toml";

type Candidate = { value: string; start: number; end: number; line: number };

function quotedEnd(text: string, start: number): number | undefined {
  const quote = text[start];
  const delimiter = text.startsWith(quote.repeat(3), start) ? quote.repeat(3) : quote;
  for (let end = start + delimiter.length; end < text.length; end++) {
    if (quote === '"' && text[end] === "\\") {
      end++;
      continue;
    }
    if (!text.startsWith(delimiter, end)) continue;
    end += delimiter.length;
    if (delimiter.length > 1) while (text[end] === quote) end++;
    return end;
  }
  return undefined;
}

function parseValue(text: string): string | undefined {
  try {
    const { value } = parse("value = " + text);
    return typeof value === "string" ? value : undefined;
  } catch {
    return undefined;
  }
}

function candidates(text: string, values: ReadonlySet<string>): Candidate[] {
  const tokens = /#[^\r\n]*|["']/g;
  const keySuffix = /[ \t]*[.=]/y;
  const tableHeader = /\uFEFF?[ \t]*\[/y;
  const result: Candidate[] = [];
  let startOfLine = 0;
  let nextLine = text.indexOf("\n");
  let line = 1;
  for (let match = tokens.exec(text); match; match = tokens.exec(text)) {
    if (match[0].startsWith("#")) continue;
    const start = match.index;
    const end = quotedEnd(text, start);
    if (end === undefined) break;
    tokens.lastIndex = end;
    while (nextLine !== -1 && nextLine < start) {
      startOfLine = nextLine + 1;
      nextLine = text.indexOf("\n", startOfLine);
      line++;
    }
    tableHeader.lastIndex = startOfLine;
    keySuffix.lastIndex = end;
    if (tableHeader.test(text) || keySuffix.test(text)) continue;
    const value = parseValue(text.slice(start, end));
    if (value !== undefined && values.has(value)) result.push({ value, start, end, line });
  }
  return result;
}

/**
 * Mark each matching value for a fresh TOML parse to verify its position.
 * Reserve existing strings at the caller's target paths to prevent marker collisions.
 */
export function markTomlStringValues(
  content: string,
  values: ReadonlySet<string>,
  reserved: ReadonlySet<string>,
): { text: string; marks: Map<string, { value: string; line: number }> } {
  const marks = new Map<string, { value: string; line: number }>();
  if (values.size === 0) return { text: content, marks };

  const parts: string[] = [];
  let cursor = 0;
  let id = 0;
  for (const { value, start, end, line } of candidates(content, values)) {
    let mark: string;
    do mark = "__kit_toml_string_source_" + id++;
    while (reserved.has(mark) || values.has(mark));
    marks.set(mark, { value, line });
    parts.push(content.slice(cursor, start), JSON.stringify(mark));
    cursor = end;
  }
  parts.push(content.slice(cursor));
  return { text: parts.join(""), marks };
}
