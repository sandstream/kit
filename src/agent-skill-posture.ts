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
 * Other harnesses keep project skills in folders this row does not read (`.cursor/skills`,
 * `.opencode/skills`, `.gemini/skills`, `.github/skills`, `.grok/skills`). A skill installed there
 * was absent with no word said (kit-research unslop-anything-vs-kit; `.grok/skills` from
 * ub-mode-vs-kit, whose subject installs there), so a folder that exists is named as unread.
 * Reading them is a separate decision: each vendor's layout has to be checked first.
 */
import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { PROJECT_SKILL_DIRS } from "./agent-sbom.js";
import { codexHome } from "./agent-audit-user.js";
import type { SecurityCheckResult } from "./check-security.js";
import { parseSkillManifest, type SkillManifest } from "./skill/test.js";
import { shown } from "./agent-trifecta.js";
import { executablesRow } from "./agent-executables.js";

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

/** [scope, absolute dir, shown] for every skills directory Claude Code or Codex loads. */
function skillBases(
  cwd: string,
  home: string,
  env: Record<string, unknown>,
): [SkillScope, string, string][] {
  const bases: [SkillScope, string, string][] = PROJECT_SKILL_DIRS.map((rel) => [
    "project",
    join(cwd, ...rel.split("/")),
    rel,
  ]);
  if (realOrSelf(cwd) === realOrSelf(home)) return bases;
  const codex = codexHome(home, env);
  bases.push(
    ["user", join(home, ".claude", "skills"), "~/.claude/skills"],
    ["user", join(home, ".agents", "skills"), "~/.agents/skills"],
    ["user", join(codex.dir, "skills"), `${codex.shown}/skills`],
  );
  return bases;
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

/** Who may invoke the skill, with `(default)` on each value the skill did not declare. */
export function invocationPhrase(m: SkillManifest): string {
  const model =
    m.disableModelInvocation === undefined
      ? "model-invocable (default)"
      : m.disableModelInvocation
        ? "model-invocation disabled"
        : "model-invocable";
  const user =
    m.userInvokable === undefined
      ? "user-invokable (default)"
      : m.userInvokable
        ? "user-invokable"
        : "not user-invokable";
  return `${model}, ${user}`;
}

/** Project skill folders other harnesses load and this posture does not read, with their harness. */
const UNREAD_PROJECT_SKILL_DIRS: [rel: string, harness: string][] = [
  [".cursor/skills", "Cursor"],
  [".opencode/skills", "OpenCode"],
  [".gemini/skills", "Gemini CLI"],
  [".github/skills", "GitHub Copilot"],
  // The path comes from a skill's install instructions (kit-research ub-mode-vs-kit), not from a
  // vendor document; naming a folder that exists is safe either way.
  [".grok/skills", "Grok"],
];

function isDir(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** The unread skill folders present in `cwd`, as shown: `.cursor/skills (Cursor, 2 skill(s))`. */
function unreadSkillFolders(cwd: string): string[] {
  return UNREAD_PROJECT_SKILL_DIRS.filter(([rel]) => isDir(join(cwd, ...rel.split("/")))).map(
    ([rel, harness]) =>
      `${rel} (${harness}, ${skillDirs(join(cwd, ...rel.split("/"))).length} skill(s))`,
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
  const detail = `${tools.text}; ${invocationPhrase(p.manifest)}`;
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
        "no skills in .claude/skills, .agents/skills or .codex/skills here or at user level",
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
