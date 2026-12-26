/**
 * Default skill posture, for `kit agent-audit`: which skills the agent has in this checkout
 * (`<dir>/<name>/SKILL.md` for Claude Code's `.claude/skills` and Codex's `.agents/skills` and
 * `.codex/skills`) and at user level (`~/.claude/skills`, `~/.agents/skills` and the Codex home's
 * `skills`), which tools each pre-approves (`allowed-tools`) and removes (`disallowed-tools`), and
 * who may invoke it.
 *
 * `kit skill test` already reads one skill's frontmatter. What nobody printed was the set the agent
 * is actually carrying, with the spec defaults written out. `allowed-tools` lists tools that run
 * without asking during the turn that invokes the skill; it does not restrict the skill's tools
 * (code.claude.com/docs/en/skills; agentskills.io/specification: "pre-approved to run"), so a skill
 * without it pre-approves nothing. `disallowed-tools` (Claude Code) removes tools while the skill is
 * active. A skill without `disable-model-invocation` may be invoked by the model on its own, the
 * default. Each row says which values were declared and which are defaults. Read-only; nothing is
 * run. A wildcard pre-approval warns, and so, at low severity, does Bash with no command named
 * (`Bash`, `Bash(*)`; the owner, 2026-12-26, kit-research `skill-grants-by-folder-vs-kit`). Named
 * commands, Write and WebFetch do not. A folder with a `skill.toml` and no SKILL.md is named as not
 * read: kit does not know whether Codex loads it (`metaharness-artex-defense-vs-kit`).
 *
 * The folders come from the harness table (src/utils/harness-paths.ts): Claude Code's and Codex's,
 * and since decision-sweep Wave 2 item 2.2 Cursor's, OpenCode's, Gemini CLI's, Copilot's and Grok's
 * (`.cursor/skills`, `.opencode/skills`, `.gemini/skills`, `.github/skills`, `.grok/skills`, and
 * their user-level folders), where a skill was absent with no word said (kit-research
 * unslop-anything-vs-kit, ub-mode-vs-kit). A project folder the table marks unread is named.
 */
import { readdirSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { codexHome, shownIn } from "./agent-audit-user.js";
import type { SecurityCheckResult } from "./security-types.js";
import {
  parseSkillManifestWithToolSource,
  skillInvocationPosture,
  type SkillManifest,
} from "./skill/test.js";
import { shown } from "./agent-trifecta.js";
import { executablesRow } from "./agent-executables.js";
import { pathsReadBy, pathsUnreadBy, shownPath } from "./utils/harness-paths.js";
import { reportedPositionOrLabels, validatedFindingFile } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

type SkillScope = "project" | "user";

interface SkillPosture {
  scope: SkillScope;
  /** The skill's directory name. */
  dir: string;
  /** The skills directory it is in, as shown: `.claude/skills`, `~/.agents/skills`, … */
  base: string;
  manifest: SkillManifest | null;
  /** The skill's absolute directory. */
  path: string;
}

/** The skill dirs under `base` that hold a SKILL.md, sorted. Missing base → []. */
function skillDirs(base: string): string[] {
  let names: string[];
  try {
    names = readdirSync(base);
  } catch {
    return [];
  }
  return names.filter((n) => isFile(join(base, n, "SKILL.md"))).sort();
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** Skill folders under `base` with a `skill.toml` and no SKILL.md, sorted. */
function tomlOnlyDirs(base: string): string[] {
  try {
    return readdirSync(base)
      .filter((n) => isFile(join(base, n, "skill.toml")) && !isFile(join(base, n, "SKILL.md")))
      .sort();
  } catch {
    return [];
  }
}

function realOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

type AllowedToolsDeclaration = { line: number; value: string };
type ManifestRead = {
  manifest: SkillManifest | null;
  status: "complete" | "malformed" | "unavailable";
  allowedToolsLine?: number;
};

interface CheckedSkillPosture extends SkillPosture {
  source: ManifestRead;
  file: string;
}

/** Accept the flat scalar and list forms understood by the skill manifest parser. */
function supportedToolItem(value: string): boolean {
  const item = value.trim();
  const quote = item[0];
  const quoted = quote === "'" || quote === '"';
  if (quoted ? !item.endsWith(quote) : /:\s/.test(item)) return false;
  const tool = quoted ? item.slice(1, -1) : item;
  return /^(?:\*|[A-Za-z0-9_][\w.-]*(?:\([^(),[\]{}'"#\\]*\))?)$/.test(tool);
}

function supportedToolsValue(value: string): boolean {
  const text = value.trim();
  const bracketed = text.startsWith("[");
  if (bracketed !== text.endsWith("]")) return false;
  const list = bracketed ? text.slice(1, -1).trim() : text;
  return (
    list === "" || (bracketed ? list.replace(/,$/, "") : list).split(",").every(supportedToolItem)
  );
}

const FRONTMATTER_KEY = /^[A-Za-z0-9_-]+:/;
const EMPTY_OR_COMMENT = /^[ \t]*(?:#.*)?$/;

// List items must be contiguous because the manifest parser stops at the first other line.
function supportedToolsBlock(lines: string[], inline: boolean): boolean {
  let separated = false;
  let indent: string | undefined;
  for (const line of lines) {
    if (EMPTY_OR_COMMENT.test(line)) {
      separated = true;
      continue;
    }
    if (FRONTMATTER_KEY.test(line)) return true;
    const item = /^( +)-[ \t]+(.+)$/.exec(line);
    if (inline || separated || !item || (indent && indent !== item[1])) return false;
    if (!supportedToolItem(item[2])) return false;
    indent = item[1];
  }
  return true;
}

function readableDeclaration(text: string, declaration?: AllowedToolsDeclaration): boolean {
  const lines = text.split("\n");
  if (!/^---(?:[ \t]|$)/.test(lines[0].trim())) return true;
  if (lines[0] !== "---") return false;
  const closing = lines.findIndex((line, index) => index > 0 && line.startsWith("---"));
  if (closing < 0 || lines[closing] !== "---") return false;
  const header = lines.slice(1, closing);
  const firstKey = header.find((line) => !EMPTY_OR_COMMENT.test(line));
  if (firstKey !== undefined && !FRONTMATTER_KEY.test(firstKey)) return false;
  if (
    header.some(
      (line) => /^[^ \t]/.test(line) && !EMPTY_OR_COMMENT.test(line) && !FRONTMATTER_KEY.test(line),
    )
  ) {
    return false;
  }
  if (!declaration) return true;
  if (declaration.line > closing || !supportedToolsValue(declaration.value)) return false;
  return supportedToolsBlock(
    lines.slice(declaration.line, closing),
    declaration.value.trim() !== "",
  );
}

function readManifest(path: string): ManifestRead {
  let bytes: Buffer | null;
  try {
    bytes = readRegularFileBytesIfPresent(path);
  } catch {
    return { manifest: null, status: "unavailable" };
  }
  if (bytes === null) return { manifest: null, status: "unavailable" };
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/\r\n/g, "\n");
    const { manifest, declaration } = parseSkillManifestWithToolSource(text);
    return {
      manifest,
      status: readableDeclaration(text, declaration) ? "complete" : "malformed",
      allowedToolsLine: declaration?.line,
    };
  } catch {
    return { manifest: null, status: "malformed" };
  }
}

/** Skill folders the posture reads, from the harness table (src/utils/harness-paths.ts). */
const READ = pathsReadBy("skill-posture", { surface: "skills" });
/** Project skill folders other harnesses load that the posture does not read yet: named, not silent. */
const UNREAD = pathsUnreadBy("skill-posture", { surface: "skills", base: "project" });

/** [scope, absolute dir, shown] for every skills directory the posture reads. */
function skillBases(
  cwd: string,
  home: string,
  env: Record<string, unknown>,
): [SkillScope, string, string][] {
  const atHome = realOrSelf(cwd) === realOrSelf(home);
  const codex = codexHome(home, env);
  return READ.filter((h) => h.base === "project" || !atHome).map((h) => {
    if (h.base === "project") return ["project", join(cwd, ...h.parts), shownPath(h)];
    const dir = h.base === "home" ? join(home, ...h.parts) : join(codex.dir, ...h.parts);
    return ["user", dir, shownPath(h, codex.shown)];
  });
}

/**
 * Every installed skill, project first, Claude Code's directory before Codex's. A SKILL.md reached
 * twice (a skill linked from `~/.agents/skills` into `~/.claude/skills`, or a checkout that is the
 * home directory) is listed once.
 */
export function readSkillPostures(
  cwd: string,
  home: string,
  env: Record<string, unknown> = {},
): SkillPosture[] {
  return checkedSkillPostures(cwd, home, env).map(({ scope, dir, base, manifest, path }) => ({
    scope,
    dir,
    base,
    manifest,
    path,
  }));
}

function checkedSkillPostures(
  cwd: string,
  home: string,
  env: Record<string, unknown>,
): CheckedSkillPosture[] {
  const out: CheckedSkillPosture[] = [];
  const seen = new Set<string>();
  for (const [scope, abs, base] of skillBases(cwd, home, env)) {
    for (const dir of skillDirs(abs)) {
      const file = join(abs, dir, "SKILL.md");
      const real = realOrSelf(file);
      if (seen.has(real)) continue;
      seen.add(real);
      const source = readManifest(real);
      out.push({
        scope,
        dir,
        base,
        manifest: source.manifest,
        path: join(abs, dir),
        source,
        file: shownIn(base, abs, file),
      });
    }
  }
  return out;
}

/** Bash pre-approved for any command: `Bash`, `Bash()`, `Bash(*)` or `Bash(:*)`. */
function anyBash(m: SkillManifest): boolean {
  return (m.allowedTools ?? []).some((t) => /^Bash(?:\(\s*:?\**\s*\))?$/i.test(t));
}

/** `allowed-tools` (pre-approved) and `disallowed-tools` (removed) as one phrase; wildcard warns. */
export function toolsPhrase(m: SkillManifest): { text: string; wildcard: boolean } {
  const tools = m.allowedTools;
  const removed = m.disallowedTools?.length
    ? `, disallowed-tools (removed): ${m.disallowedTools.map(shown).join(", ")}`
    : "";
  const phrase = (text: string, wildcard = false) => ({ text: text + removed, wildcard });
  if (tools === undefined) return phrase("allowed-tools not declared: no tool pre-approved");
  if (tools.some((t) => t === "*" || t === "all"))
    return phrase(
      `allowed-tools: ${tools.map(shown).join(", ")} (wildcard: every tool pre-approved)`,
      true,
    );
  if (tools.length === 0) return phrase("allowed-tools: none");
  return phrase(`allowed-tools (pre-approved): ${tools.map(shown).join(", ")}`);
}

function isDir(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** The unread skill folders present in `cwd`, as shown: `.cursor/skills (Cursor, 2 skill(s))`. */
function unreadSkillFolders(cwd: string): string[] {
  return UNREAD.filter((h) => isDir(join(cwd, ...h.parts))).map(
    (h) => `${shownPath(h)} (${h.harness}, ${skillDirs(join(cwd, ...h.parts)).length} skill(s))`,
  );
}

function row(status: "pass" | "warn", name: string, detail: string): SecurityCheckResult {
  return { category: "exposure", name, status, detail };
}

function postureLabel(p: SkillPosture): string {
  const where = p.base.endsWith(".claude/skills") ? "" : `, ${p.base}`;
  return `skill ${shown(p.dir)} (${p.scope}${where})`;
}

function postureFinding(
  p: CheckedSkillPosture,
  label: string,
  detail: string,
): SecurityCheckResult {
  const file = validatedFindingFile(p.file);
  const line = p.source.allowedToolsLine;
  const pattern =
    line === undefined
      ? "skill-allowed-tools-default"
      : toolsPhrase(p.manifest!).wildcard
        ? "skill-allowed-tools-wildcard"
        : "skill-allowed-tools-bash";
  const evidence = reportedPositionOrLabels(file, file === undefined ? undefined : line, pattern);
  return {
    ...row("warn", label, detail),
    hasFindings: true,
    ...(evidence.status === "located"
      ? { expectedLocatedFindingCount: 1 }
      : { expectedReportedFindingCount: 1 }),
    findingSources: [{ evidence }],
  };
}

function postureRow(p: CheckedSkillPosture): SecurityCheckResult {
  const label = postureLabel(p);
  if (p.source.status !== "complete" || !p.manifest) {
    return {
      ...row(
        "warn",
        label,
        p.source.status === "malformed"
          ? "SKILL.md tool declaration could not be verified"
          : "SKILL.md could not be read",
      ),
      scanIncomplete: true,
      didNotRun: true,
      evidenceStatus: p.source.status === "malformed" ? "malformed" : "unavailable",
    };
  }
  const tools = toolsPhrase(p.manifest);
  const detail = `${tools.text}; ${skillInvocationPosture(p.manifest)}`;
  if (tools.wildcard) return postureFinding(p, label, detail);
  if (!anyBash(p.manifest)) return row("pass", label, detail);
  return {
    ...postureFinding(p, label, `${detail}; Bash is pre-approved for any command`),
    severity: "low",
    suggestion: "name the commands the skill needs, for example Bash(git status:*)",
  };
}

/** The posture row, then a row naming any native executable in the skill's folder. */
function postureRows(p: CheckedSkillPosture): SecurityCheckResult[] {
  const executables = executablesRow(postureLabel(p), p.path);
  return executables ? [postureRow(p), executables] : [postureRow(p)];
}

/**
 * One row per installed skill. A wildcard `allowed-tools` is a `warn`, the same judgement
 * `kit skill test` makes; nothing here is a `fail`, so the exit code of
 * `kit agent-audit` does not change.
 */
export function runAgentSkillPosture(
  cwd: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  const postures = checkedSkillPostures(cwd, home, env);
  const toml = skillBases(cwd, home, env).flatMap(([, abs, base]) =>
    tomlOnlyDirs(abs).map((dir) => shown(`${base}/${dir}`)),
  );
  const unread = [
    ...unreadSkillFolders(cwd),
    ...(toml.length ? [`${toml.join(", ")} (skill.toml without SKILL.md)`] : []),
  ];
  const unreadRows = unread.length
    ? [
        row(
          "warn",
          "skill posture: folders not read",
          `${unread.join(", ")}: present, but neither this posture nor the agent-audit script scan reads them`,
        ),
      ]
    : [];
  if (postures.length === 0) {
    return [
      row(
        "pass",
        "skill posture",
        "no skills in any harness skill folder kit reads, here or at user level",
      ),
      ...unreadRows,
    ];
  }
  const project = postures.filter((p) => p.scope === "project").length;
  const summary = row(
    "pass",
    "skill posture",
    `${postures.length} skill(s): ${project} in this checkout, ${postures.length - project} at user level`,
  );
  return [summary, ...unreadRows, ...postures.flatMap(postureRows)];
}
