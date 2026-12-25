/**
 * New constants no reader can check, listed under the review gate's comment (kit-research
 * `anacron-backdoor-vs-kit`; the owner approved it 2026-12-25). The anacron backdoor kept its key in
 * one long string inside an error message. The list blocks nothing and changes no decision.
 *
 * A constant is 60 or more characters in one run that mixes upper case, lower case and digits, on an
 * added line outside tests, lock files, data and documentation. A hash in lower-case hex does not
 * count: pins and checksums look like that. Not seen: a constant split in parts, and a file whose
 * diff the API leaves out. The constant itself is never repeated, because it can be a secret.
 */
export interface ChangedFile {
  filename: string;
  /** The unified diff of one file as the GitHub API gives it; absent for a large or binary file. */
  patch?: string;
}

export interface UnreadableConstant {
  path: string;
  line: number;
  length: number;
}

const RUN = /[A-Za-z0-9+/_-]{60,}={0,2}/g;
const SKIPPED =
  /(?:^|\/)(?:tests?|__tests__|fixtures?|testdata|vendor|node_modules|docs?)\/|\.(?:test|spec)\.[^/]+$|_test\.\w+$|(?:NOTICES?|LICEN[SC]ES?|COPYING)$|\.test-support\.|(?:^|\/)test_[^/]+$|(?:^|[-.])lock(?:file)?(?:\.[a-z]+)?$|lock\.(?:json|ya?ml)$|(?:^|\/)go\.sum$|\.(?:json|jsonl|csv|tsv|txt|md|mdx|svg|css|pem|crt|sig|asc|map|snap|sum|sarif)$/i;

/** Upper case, lower case and digits, and not a path or an identifier made of words. */
function unreadable(run: string): boolean {
  if (!/[a-z]/.test(run) || !/[A-Z]/.test(run) || !/\d/.test(run)) return false;
  const words = run.match(/[A-Z]?[a-z]{4,}/g) ?? [];
  return words.join("").length < run.length / 2;
}

/** The added lines of one file's patch with their line numbers in the new file. */
function addedLines(patch: string): Array<{ line: number; text: string }> {
  const out: Array<{ line: number; text: string }> = [];
  let line = 0;
  for (const text of patch.split("\n")) {
    const hunk = /^@@ -\S+ \+(\d+)/.exec(text);
    if (hunk) line = Number(hunk[1]) - 1;
    else if (!/^[-\\]/.test(text)) line++;
    if (!hunk && text.startsWith("+")) out.push({ line, text: text.slice(1) });
  }
  return out;
}

export function unreadableConstants(files: readonly ChangedFile[]): UnreadableConstant[] {
  return files
    .filter((f) => f.patch && !SKIPPED.test(f.filename))
    .flatMap(({ filename: path, patch }) =>
      addedLines(patch!).flatMap(({ line, text }) => {
        const run = text.match(RUN)?.find(unreadable);
        return run ? [{ path, line, length: run.length }] : [];
      }),
    );
}

const MOST = 10;
/** A path from the pull request as inline code: no backtick or line break can leave it. */
const code = (path: string): string => `\`${path.replace(/[`\r\n]/g, "?").slice(0, 200)}\``;

/** The text under the gate's comment, or an empty string. */
export function unreadableConstantsNote(files: readonly ChangedFile[]): string {
  const found = unreadableConstants(files);
  if (found.length === 0) return "";
  const rows = found
    .slice(0, MOST)
    .map((c) => `- ${code(`${c.path}:${c.line}`)} adds ${c.length} characters no reader can check`);
  if (found.length > MOST) rows.push(`- and ${found.length - MOST} more`);
  return `\n\n**Constants to explain** (this blocks nothing): what is each one, and where does it come from?\n\n${rows.join("\n")}`;
}
