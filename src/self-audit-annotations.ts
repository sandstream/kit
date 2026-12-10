import { falsePositiveMarkSchema } from "./finding-evidence.js";

/** Read the annotation only when the caller has identified an actual comment. */
export function hasSelfAuditReason(comment: string, marker: string): boolean {
  const match = /^kit-self-audit:[ \t]*([a-z-]+)[ \t]*:[ \t]*(.*)$/.exec(comment.trim());
  return match?.[1] === marker && falsePositiveMarkSchema.safeParse({ reason: match[2] }).success;
}

// Skip quoted literals before looking for comments. Offsets and newlines remain unchanged.
const JAVASCRIPT_TOKENS =
  /"(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*'|`(?:\\[\s\S]|[^`\\])*`|\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\r\n]*/g;
const blank = (token: string): string => token.replace(/[^\r\n]/g, " ");

export function catchAuditSource(text: string): {
  code: string;
  structure: string;
  justified: number[];
} {
  const justified: number[] = [];
  const code = text.replace(JAVASCRIPT_TOKENS, (token: string, offset: number) => {
    if (!token.startsWith("/")) return token;
    if (token.startsWith("//") && hasSelfAuditReason(token.slice(2), "allow-catch-success")) {
      justified.push(offset);
    }
    return blank(token);
  });
  return { code, structure: code.replace(JAVASCRIPT_TOKENS, blank), justified };
}

const R13_CATCH_RE = /(?<![\w$.])catch\s*(?:\([^)]*\)\s*)?\{/g;
const R13_SUCCESS_RETURN_RE =
  /\breturn\b[^;]*?(?:\b(?:available|ok|verified|passed|success)\s*:\s*true\b|status\s*:\s*["']pass["'])/;
const R13_SURFACING_RE =
  /(?:console\.(?:error|warn|log)|throw\b|\blog[A-Z]\w*\s*\(|process\.exitCode)/;

function catchBodyEnd(text: string, keyword: number, start: number): number {
  let limit = keyword;
  for (let line = 0; line < 14; line++) {
    const next = text.indexOf("\n", limit);
    if (next === -1) {
      limit = text.length;
      break;
    }
    limit = next + 1;
  }
  let depth = 1;
  for (let offset = start; offset < limit; offset++) {
    if (text[offset] === "{") depth++;
    if (text[offset] === "}" && --depth === 0) return offset;
  }
  return limit;
}

export function catchFalseGreenLines(text: string): number[] {
  const findings: number[] = [];
  if (!text.includes("catch")) return [];
  const { code, structure, justified } = catchAuditSource(text);
  let line = 1;
  let nextLine = code.indexOf("\n");
  for (const match of structure.matchAll(R13_CATCH_RE)) {
    const start = match.index + match[0].length;
    const end = catchBodyEnd(structure, match.index, start);
    if (!R13_SUCCESS_RETURN_RE.test(code.slice(start, end))) continue;
    if (R13_SURFACING_RE.test(structure.slice(start, end))) continue;
    if (justified.some((offset) => offset >= start && offset < end)) continue;
    while (nextLine !== -1 && nextLine < match.index) {
      line++;
      nextLine = code.indexOf("\n", nextLine + 1);
    }
    findings.push(line);
  }
  return findings;
}
