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
 * run. Only a wildcard pre-approval warns; how to score other pre-approvals is an owner decision
 * (kit-research `redamon-vs-kit`, O1).
 *
 * The folders come from the harness table (src/utils/harness-paths.ts): Claude Code's and Codex's,
 * and since decision-sweep Wave 2 item 2.2 Cursor's, OpenCode's, Gemini CLI's, Copilot's and Grok's
 * (`.cursor/skills`, `.opencode/skills`, `.gemini/skills`, `.github/skills`, `.grok/skills`, and
 * their user-level folders), where a skill was absent with no word said (kit-research
 * unslop-anything-vs-kit, ub-mode-vs-kit). A project folder the table marks unread is named.
 */
import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { codexHome } from "./agent-audit-user.js";
import type { SecurityCheckResult } from "./security-types.js";
import { parseSkillManifest, skillInvocationPosture, type SkillManifest } from "./skill/test.js";
import { shown } from "./agent-trifecta.js";
import { executablesRow } from "./agent-executables.js";
import { pathsReadBy, pathsUnreadBy, shownPath } from "./utils/harness-paths.js";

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

function realOrSelf(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

function readManifest(path: string): SkillManifest | null {
  try {
    return parseSkillManifest(readFileSync(path, "utf8"));
  } catch {
    return null;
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
  const out: SkillPosture[] = [];
  const seen = new Set<string>();
  for (const [scope, abs, base] of skillBases(cwd, home, env)) {
    for (const dir of skillDirs(abs)) {
      const file = join(abs, dir, "SKILL.md");
      const real = realOrSelf(file);
      if (seen.has(real)) continue;
      seen.add(real);
      out.push({ scope, dir, base, manifest: readManifest(file), path: join(abs, dir) });
    }
  }
  return out;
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

function postureRow(p: SkillPosture): SecurityCheckResult {
  const label = postureLabel(p);
  if (!p.manifest) return row("warn", label, "SKILL.md could not be read");
  const tools = toolsPhrase(p.manifest);
  const detail = `${tools.text}; ${skillInvocationPosture(p.manifest)}`;
  return row(tools.wildcard ? "warn" : "pass", label, detail);
}

/** The posture row, then a row naming any native executable in the skill's folder. */
function postureRows(p: SkillPosture): SecurityCheckResult[] {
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
  const postures = readSkillPostures(cwd, home, env);
  const unread = unreadSkillFolders(cwd);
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
