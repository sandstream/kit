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
