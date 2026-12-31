/**
 * kit memory — transcript content flattening shared by the harness parsers.
 *
 * Lives apart from parser.ts so a harness parser (droid.ts) can use it without importing parser.ts,
 * which imports every harness parser: that pair was a load-time import cycle.
 */

export interface ContentBlock {
  type?: string;
  text?: string;
  name?: string;
  input?: unknown;
  id?: string;
  tool_use_id?: string;
  is_error?: boolean;
}
export type Content = string | ContentBlock[] | undefined;

/** Flatten transcript content (string or block array) into searchable plain text. */
export function extractText(content: Content): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((b) => {
        if (b?.type === "text") return b.text ?? "";
        if (b?.type === "tool_use") return `[Tool: ${b.name ?? "unknown"}]`;
        if (b?.type === "tool_result") return "[Tool Result]";
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

/**
 * SQL that is true for a row (`m`) holding words, not only the markers `extractText` writes for tool
 * calls and results. Every line of a marker row starts with one, and its last line ends with `]`.
 */
export const SAID_SOMETHING_SQL =
  "NOT ((substr(m.content, 1, 7) = '[Tool: ' OR substr(m.content, 1, 13) = '[Tool Result]')" +
  " AND substr(m.content, -1) = ']'" +
  " AND instr(replace(m.content, char(10) || '[Tool', ''), char(10)) = 0)";
