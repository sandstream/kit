/**
 * The source files Semgrep did not really read, for `kit check`'s SAST row (kit-research
 * `vypr-vyql-vs-kit`; the owner approved it 2026-12-25). "3 scanned files and no findings" reads as
 * clean when the other ten were never looked at.
 *
 * Two groups, because Semgrep's own list hides the second:
 *   - **not read:** tracked by git, absent from `paths.scanned` (over the size limit, or matched by
 *     `.semgrepignore`). The folders and test files kit itself excludes are left out,
 *     and so are minified files: in 202 real apps they were most of the list, and nobody edits them.
 *   - **no rule for the language:** Semgrep lists a file as scanned when any general text rule ran on
 *     it. Its status table on stderr says how many rules each language had. With `p/default` on
 *     1.187.0, Dart, Vue and PowerShell files get text rules only, and still count as scanned.
 *
 * Without git, or without the table (another Semgrep version may print it differently), kit says
 * nothing about that group: silence here is not a claim that everything was read.
 */
import { posix } from "node:path";

import { SEMGREP_EXCLUDES } from "./scanners.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

/** File extension to Semgrep's language ids; any of them in the table counts. */
const LANGUAGES: Readonly<Record<string, readonly string[]>> = Object.fromEntries(
  [
    ["js jsx mjs cjs", "js javascript ts"],
    ["ts tsx mts cts", "ts typescript"],
    ["py", "python python3 python2"],
    ["kt kts", "kotlin kt"],
    ["cs", "csharp"],
    ["c h", "c cpp"],
    ["cc cpp cxx hpp hh", "cpp c++"],
    ["sh bash", "bash sh"],
    ["rb", "ruby"],
    ["rs", "rust"],
    ["ex exs", "elixir"],
    ["sol", "solidity"],
    ["ml", "ocaml"],
    ["clj", "clojure"],
    ["jl", "julia"],
    ["ps1 psm1", "powershell"],
    ["pl pm", "perl"],
    ["m mm", "objective-c"],
    ...["java", "go", "php", "scala", "swift", "dart", "lua", "vue", "svelte", "groovy", "r"].map(
      (l) => [l, l],
    ),
  ].flatMap(([exts, ids]) => exts!.split(" ").map((ext) => [ext, ids!.split(" ")])),
);

const extension = (path: string): string => posix.extname(path).slice(1).toLowerCase();

/** The languages Semgrep's status table names with at least one rule; null when there is no table. */
export function semgrepRuleLanguages(stderr: string): Set<string> | null {
  const lines = stderr.split("\n");
  const head = lines.findIndex((l) => /^\s*Language\s+Rules\s+Files\b/.test(l));
  if (head < 0) return null;
  const found = new Set<string>();
  for (const line of lines.slice(head + 2)) {
    const row = /^\s+(\S+)\s+(\d+)\s+\d+(?:\s|$)/.exec(line);
    if (!row) break;
    if (row[2] !== "0") found.add(row[1]!.toLowerCase());
  }
  return found.size > 0 ? found : null;
}

const excluded = SEMGREP_EXCLUDES.map((glob) =>
  glob.includes("*")
    ? new RegExp(`(?:^|/)${glob.replaceAll(".", "\\.").replaceAll("*", "[^/]*")}(?:/|$)`)
    : new RegExp(`(?:^|/)${glob.replaceAll(".", "\\.")}(?:/|$)`),
);

export interface UnreadSource {
  notRead: string[];
  noRules: string[];
}

export function unreadSource(
  tracked: readonly string[],
  scanned: readonly string[],
  languages: ReadonlySet<string> | null,
): UnreadSource {
  const read = new Set(scanned.map((p) => p.replaceAll("\\", "/").replace(/^(?:\.\/)+/, "")));
  const source = tracked.filter(
    (p) =>
      LANGUAGES[extension(p)] && !/[.-]min\.\w+$/.test(p) && !excluded.some((glob) => glob.test(p)),
  );
  return {
    notRead: source.filter((p) => !read.has(p)),
    noRules: languages
      ? source.filter((p) => read.has(p) && !LANGUAGES[extension(p)]!.some((l) => languages.has(l)))
      : [],
  };
}

const MOST_TYPES = 5;

/** `14 .kt, 2 .swift`, the most common type first. */
function byType(paths: readonly string[]): string {
  const counts = new Map<string, number>();
  for (const p of paths) counts.set(extension(p), (counts.get(extension(p)) ?? 0) + 1);
  const sorted = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const more = sorted.length > MOST_TYPES ? `, and ${sorted.length - MOST_TYPES} more type(s)` : "";
  return `${sorted
    .slice(0, MOST_TYPES)
    .map(([ext, n]) => `${n} .${ext}`)
    .join(", ")}${more}`;
}

/** The sentences for the check row, or an empty string. */
export function describeUnread({ notRead, noRules }: UnreadSource): string {
  const out: string[] = [];
  if (notRead.length > 0) out.push(`not read: ${byType(notRead)} (too large, or ignored)`);
  if (noRules.length > 0)
    out.push(`no rule for the language, only general text rules: ${byType(noRules)}`);
  return out.length > 0 ? `. Source files ${out.join("; ")}` : "";
}

/** The sentences for one Semgrep run in `root`; empty when git or the report cannot say. */
export async function unreadSentence(
  root: string,
  run: { stdout: string; stderr?: string },
): Promise<string> {
  const git = await execFileNoThrow("git", ["-c", "core.fsmonitor=false", "ls-files", "-z"], {
    cwd: root,
    timeout: 10_000,
  });
  if (!git.ok) return "";
  try {
    const scanned = (JSON.parse(run.stdout) as { paths: { scanned: string[] } }).paths.scanned;
    const tracked = git.stdout.split("\0").filter(Boolean);
    return describeUnread(unreadSource(tracked, scanned, semgrepRuleLanguages(run.stderr ?? "")));
  } catch {
    return "";
  }
}
