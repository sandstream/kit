/**
 * Dead references on the ordinary lines of the files an agent loads at start.
 *
 * `instruction-constraints-repo.ts` reads rule lines only ("never", "always"), so of five broken
 * references in one project (a file, a folder, a script, an import, a rule's file) kit named one
 * (kit-research `agentic-testbench-vs-kit`). This reads the rest:
 *   - a path in backticks, by the same evidence as a rule line: deleted in git history, or missing
 *     from a folder that exists;
 *   - `npm run <script>` (pnpm, yarn and bun too), when no `package.json` in the tree has it;
 *   - an `@path` import in a file whose harness expands imports, when the file does not exist.
 *
 * Skills, commands and subagents are left out: they load on demand and often name files of the
 * project they are used on, not of the one they sit in. Text and file names only, no model
 * (ADR-0001), nothing run.
 */
import { existsSync } from "node:fs";
import { dirname, join, posix, resolve } from "node:path";
import { danglingPaths, type DanglingRef, type Lookup } from "./instruction-constraints-repo.js";
import { classifyToken, isConstraintLine, type ConstraintRef } from "./instruction-constraints.js";
import { discoverInstructionFiles, readInstructionFile } from "./instruction-scan-files.js";
import { CODE_TOKEN } from "./skill-rule-gates.js";
import { importPaths } from "./utils/instruction-imports.js";

export interface DeadReference {
  file: string;
  line: number;
  token: string;
  why: DanglingRef["evidence"] | "import" | "script";
}

export interface ReferenceScan {
  files: number;
  checked: number;
  dead: DeadReference[];
  incomplete: string[];
}

const ON_DEMAND = /(^|\/)(skills|commands|agents|prompts)\/|(^|\/)SKILL\.md$/i;
/** Files whose harness expands `@path`: Claude Code's and Gemini CLI's own. */
const EXPANDS_IMPORTS = /(^|\/)(CLAUDE(\.local)?|GEMINI)\.md$/i;
/** A line about a file that need not exist yet: written, generated, optional, or an example. */
const NOT_YET =
  /\b(creat\w*|writ(?:e|es|ing|ten)|generat\w*|output\w*|produc\w*|sav(?:e|es|ed)|add(?:s|ed|ing)?|new|optional\w*|if (?:it |they )?(?:exists?|present)|when present|gitignored|ignored|mounted|e\.g\.|for example|example|such as|like|deleted|removed|renamed|moved|legacy|formerly|no longer|(?:does|do) not exist|there (?:is|are) no|doesn't exist)\b/i;
const RUN_SCRIPT = /\b(?:npm|pnpm|yarn|bun) run ([\w.-]+(?::[\w.-]+)*)(?![\w:*<{[-])/g;
/** `internal/termsafe.CellText` is a symbol in a package; `src/thing.ts` is a made-up name. */
const NOT_A_FILE = /\.[A-Z][a-z]\w*$|(^|\/)(foo|bar|baz|thing)\b/;

interface Line {
  file: string;
  line: number;
  text: string;
  fenced: boolean;
}

function linesOf(file: string, text: string): Line[] {
  let fenced = false;
  return text.split(/\r?\n/).map((line, i) => {
    const mark = /^\s*(```|~~~)/.test(line);
    if (mark) fenced = !fenced;
    return { file, line: i + 1, text: line, fenced: fenced || mark };
  });
}

/** The line, with the one above when its sentence runs on: "there is no" often ends a line. */
function sentenceAt(lines: Line[], i: number): string {
  const above = lines[i - 1];
  const runsOn =
    above?.file === lines[i]!.file && above.text.trim() !== "" && !/[.!?:|]\s*$/.test(above.text);
  const starts = /^\s*(?:[-*+]|\d+[.)]|#+|\|)\s/.test(lines[i]!.text);
  return runsOn && !starts ? `${above.text} ${lines[i]!.text}` : lines[i]!.text;
}

function pathRefs(lines: Line[]): ConstraintRef[] {
  return lines
    .filter((l, i) => !l.fenced && !isConstraintLine(l.text) && !NOT_YET.test(sentenceAt(lines, i)))
    .flatMap((l) =>
      [...l.text.matchAll(CODE_TOKEN)].flatMap((m) => {
        const t = classifyToken(m[1]!);
        if (t?.kind !== "path" || NOT_A_FILE.test(t.probe)) return [];
        return [{ ...t, file: l.file, line: l.line, prohibitive: false }];
      }),
    );
}

/** Every script name in the tree's package.json files, or null when there is none to compare with. */
function scriptNames(ctx: Lookup): Set<string> | null {
  const names = new Set<string>();
  let read = 0;
  for (const rel of ctx.index.files) {
    if (posix.basename(rel) !== "package.json") continue;
    const text = readInstructionFile(join(ctx.root, ...rel.split("/")));
    try {
      const scripts: unknown = (JSON.parse(text ?? "") as { scripts?: unknown }).scripts;
      Object.keys(scripts && typeof scripts === "object" ? scripts : {}).forEach((n) =>
        names.add(n),
      );
      read++;
    } catch {
      ctx.incomplete.push(`${rel} (unread)`);
      return null; // a script it may define cannot be called missing
    }
  }
  return read ? names : null;
}

interface Found {
  checked: number;
  dead: DeadReference[];
}

function deadScripts(lines: Line[], ctx: Lookup): Found {
  const asked = lines.flatMap((l) =>
    [...l.text.matchAll(RUN_SCRIPT)]
      .map((m) => ({ l, script: m[1]!, token: m[0] }))
      .map((a) => ({
        ...a,
        script: a.script.replace(/\.+$/, ""),
        token: a.token.replace(/\.+$/, ""),
      })),
  );
  const names = asked.length ? scriptNames(ctx) : null;
  if (!names) return { checked: 0, dead: [] };
  const dead = asked
    .filter((a) => !names.has(a.script))
    .map((a) => ({ file: a.l.file, line: a.l.line, token: a.token, why: "script" as const }));
  return { checked: asked.length, dead };
}

/** An import written as a path: `@org/package` and `@someone` are mentions, not imports. */
const importShaped = (path: string): boolean =>
  !path.startsWith("~") &&
  (/^\.{1,2}\//.test(path) || /\.(md|mdc|txt|json|toml|ya?ml)$/i.test(path));

function deadImports(lines: Line[], root: string): Found {
  const asked = lines
    .filter((l) => !l.fenced && EXPANDS_IMPORTS.test(l.file))
    .flatMap((l) =>
      importPaths(l.text)
        .filter(importShaped)
        .map((path) => ({ l, path })),
    );
  const dead = asked
    .filter(({ l, path }) => !existsSync(resolve(dirname(join(root, l.file)), path)))
    .map(({ l, path }) => ({
      file: l.file,
      line: l.line,
      token: `@${path}`,
      why: "import" as const,
    }));
  return { checked: asked.length, dead };
}

/** One entry per file and token: a path named ten times is one thing to fix. */
function once(dead: DeadReference[]): DeadReference[] {
  const seen = new Set<string>();
  return dead
    .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    .filter((d) => {
      const key = `${d.file}\0${d.token}`;
      return !seen.has(key) && seen.add(key);
    });
}

/** Dead references on every line `scanConstraints` does not read, over the files loaded at start. */
export function scanReferences(root: string, tree: Lookup): ReferenceScan {
  const ctx: Lookup = { ...tree, incomplete: [...tree.incomplete] };
  const found = discoverInstructionFiles(root);
  ctx.incomplete.push(...found.coverageGaps.map((g) => `${g.path} (${g.reason})`));
  const files = found.files.filter((f) => !ON_DEMAND.test(f));
  const lines: Line[] = [];
  for (const file of files) {
    const text = readInstructionFile(join(root, ...file.split("/")));
    if (text === null) ctx.incomplete.push(`${file} (unread)`);
    else lines.push(...linesOf(file, text));
  }
  const paths = pathRefs(lines);
  const scripts = deadScripts(lines, ctx);
  const imports = deadImports(lines, root);
  const dead: DeadReference[] = danglingPaths(paths, ctx).map((d) => ({
    file: d.file,
    line: d.line,
    token: d.token,
    why: d.evidence,
  }));
  return {
    files: files.length,
    checked: paths.length + scripts.checked + imports.checked,
    dead: once([...dead, ...scripts.dead, ...imports.dead]),
    incomplete: ctx.incomplete,
  };
}
