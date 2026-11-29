/**
 * Default skill posture, for `kit agent-audit`: which skills the agent has in this checkout
 * (`<dir>/<name>/SKILL.md` for Claude Code's `.claude/skills` and Codex's `.agents/skills` and
 * `.codex/skills`) and at user level (`~/.claude/skills`, `~/.agents/skills` and the Codex home's
 * `skills`), what tools each declares (`allowed-tools`), and who may invoke it.
 *
 * `kit skill test` already judges one skill's scope. What nobody printed was the set the agent is
 * actually carrying, with the spec defaults written out. A skill with no `allowed-tools` claims every
 * tool, and one without `disable-model-invocation` may be invoked by the model on its own; both are
 * the defaults, so a skill that says nothing is the one with the widest posture. Each row says which
 * values were declared and which are defaults. Read-only; nothing is run.
 *
 * Other harnesses keep project skills in folders this row does not read (`.cursor/skills`,
 * `.opencode/skills`, `.gemini/skills`, `.github/skills`, `.grok/skills`). A skill installed there
 * was absent with no word said (kit-research unslop-anything-vs-kit; `.grok/skills` from
 * ub-mode-vs-kit, whose subject installs there), so a folder that exists is named as unread.
 * Reading them is a separate decision: each vendor's layout has to be checked first.
 */
import { readdirSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { PROJECT_SKILL_DIRS } from "./agent-sbom.js";
import { codexHome, shownIn } from "./agent-audit-user.js";
import type { SecurityCheckResult } from "./check-security.js";
import { reportedPositionOrLabels, validatedFindingFile } from "./reported-source-evidence.js";
import { parseSkillManifestWithToolSource, type SkillManifest } from "./skill/test.js";
import { shown } from "./agent-trifecta.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

type SkillScope = "project" | "user";

interface SkillPosture {
  scope: SkillScope;
  /** The skill's directory name. */
  dir: string;
  /** The skills directory it is in, as shown: `.claude/skills`, `~/.agents/skills`, … */
  base: string;
  manifest: SkillManifest | null;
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

function supportedToolsValue(value: string): boolean {
  const text = value.trim();
  if (/^[{|>]/.test(text) || text.startsWith("[") !== text.endsWith("]")) return false;
  const list = text.startsWith("[") ? text.slice(1, -1) : text;
  return list.split(",").every((entry) => {
    const item = entry.trim();
    const quote = item[0];
    return quote === "'" || quote === '"'
      ? item.length >= 2 && item.endsWith(quote)
      : !/["']$/.test(item);
  });
}

function supportedToolsBlock(lines: string[]): boolean {
  let separated = false;
  for (const line of lines) {
    if (line.trim() === "") {
      separated = true;
      continue;
    }
    if (!/^[ \t]/.test(line)) return true;
    const item = /^[ \t]+-[ \t]+(.+)$/.exec(line);
    if (separated || !item || !supportedToolsValue(item[1])) return false;
  }
  return true;
}

function readableDeclaration(text: string, declaration?: AllowedToolsDeclaration): boolean {
  const lines = text.split("\n");
  if (lines[0].trim() !== "---") return true;
  if (lines[0] !== "---") return false;
  const closing = lines.findIndex((line, index) => index > 0 && line.startsWith("---"));
  if (closing < 0 || lines[closing] !== "---") return false;
  if (
    lines
      .slice(1, closing)
      .some((line) => /^(?:["']allowed[-_]tools["']|allowed[-_]tools[ \t]+)[ \t]*:/i.test(line))
  )
    return false;
  if (declaration === undefined) return true;
  if (declaration.line > closing || !supportedToolsValue(declaration.value)) return false;
  return (
    declaration.value.trim() !== "" || supportedToolsBlock(lines.slice(declaration.line, closing))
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
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/\r\n?/g, "\n");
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
  return checkedSkillPostures(cwd, home, env).map(({ scope, dir, base, manifest }) => ({
    scope,
    dir,
    base,
    manifest,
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
        source,
        file: shownIn(base, abs, file),
      });
    }
  }
  return out;
}

/** `allowed-tools` as one phrase, and whether it is a bounded declaration. */
export function toolsPhrase(m: SkillManifest): { text: string; bounded: boolean } {
  const tools = m.allowedTools;
  if (tools === undefined) return { text: "allowed-tools not declared: all tools", bounded: false };
  if (tools.some((t) => t === "*" || t === "all"))
    return { text: `allowed-tools: ${tools.map(shown).join(", ")} (wildcard)`, bounded: false };
  if (tools.length === 0) return { text: "allowed-tools: none", bounded: true };
  return { text: `allowed-tools: ${tools.map(shown).join(", ")}`, bounded: true };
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

function postureFinding(
  p: CheckedSkillPosture,
  label: string,
  detail: string,
): SecurityCheckResult {
  const file = validatedFindingFile(p.file);
  const line = p.source.allowedToolsLine;
  const pattern =
    line === undefined ? "skill-allowed-tools-default" : "skill-allowed-tools-wildcard";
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
  const where = p.base.endsWith(".claude/skills") ? "" : `, ${p.base}`;
  const label = `skill ${shown(p.dir)} (${p.scope}${where})`;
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
  const detail = `${tools.text}; ${invocationPhrase(p.manifest)}`;
  return tools.bounded ? row("pass", label, detail) : postureFinding(p, label, detail);
}

/**
 * One row per installed skill. An undeclared or wildcard `allowed-tools` is a `warn`, the same
 * judgement `kit skill test` makes; nothing here is a `fail`, so the exit code of
 * `kit agent-audit` does not change.
 */
export function runAgentSkillPosture(
  cwd: string,
  home: string,
  env: Record<string, unknown> = {},
): SecurityCheckResult[] {
  const postures = checkedSkillPostures(cwd, home, env);
  const unread = unreadSkillFolders(cwd);
  const unreadRows: SecurityCheckResult[] = unread.length
    ? [
        {
          ...row(
            "warn",
            "skill posture: folders not read",
            `${unread.join(", ")}: present, but neither this posture nor the agent-audit script scan reads them`,
          ),
          didNotRun: true,
          scanIncomplete: true,
          evidenceStatus: "unsupported",
        },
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
  return [summary, ...unreadRows, ...postures.map(postureRow)];
}
