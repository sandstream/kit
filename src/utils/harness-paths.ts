/**
 * One table of the files each agent harness reads: its skills, rules, instructions, commands,
 * subagents, plugins, MCP config, hooks and permission rules, at project and user level.
 *
 * Before this table each kit reader kept its own list (`AGENT_DIRS` in agent-audit,
 * `PROJECT_SKILL_DIRS` and `OTHER_HARNESS_SKILL_DIRS` in agent-sbom, `INSTRUCTION_NAMES` and
 * `INSTRUCTION_DOT_DIRS` in the instruction scan, `USER_AGENT_DIRS` in the user audit, `RULE_DIRS`
 * in the unread-surfaces row, the skill folders in the install gate), and the lists differed: a
 * skill in `.opencode/skills` was read by no reader and named by one, and `.augment-guidelines`,
 * which `kit agent-config` writes, was not an instruction file (kit-research
 * `decision-sweep-2026-12-04` Wave 2, `unslop-anything-vs-kit`, `safe-anything-vs-kit`,
 * `agents-md-ignored-relevance-vs-kit` G3). Every reader now derives its list from here, and
 * `src/harness-paths-parity.test.ts` checks that each reader covers each path it is meant to read.
 *
 * A path a reader does not read yet carries that reader in `unread`, with no silence: the
 * unread-surfaces and skill-posture rows name it when it is present. Emptying an `unread` list is
 * the change that makes kit read the path; the parity test then fails until the reader does.
 *
 * `source` cites the vendor's own documentation, or says why the path is unverified. A citation with
 * a date was re-read for this table on that date; one without a date was read by an earlier change
 * and not re-read here. Paths are POSIX-style segments for display; callers build file paths with
 * `node:path` `join(base, ...parts)`. ADR-0006: this module imports nothing from the repository.
 */

/** What a harness loads from a path. */
export type HarnessSurface =
  | "instructions"
  | "skills"
  | "rules"
  | "commands"
  | "agents"
  | "plugins"
  | "mcp"
  | "hooks"
  | "permissions";

/** Where a path starts: the project root, the home directory, or the Codex home (`$CODEX_HOME`). */
export type HarnessBase = "project" | "home" | "codex-home";

/** The kit readers that open harness files. */
export type HarnessReader =
  | "agent-audit"
  | "agent-audit-user"
  | "triage-instructions"
  | "skill-posture"
  | "agent-sbom"
  | "install-gate";

export interface HarnessPath {
  harness: string;
  surface: HarnessSurface;
  base: HarnessBase;
  /** Segments under the base; one segment for a root file such as `CLAUDE.md`. */
  parts: readonly string[];
  /** A directory the harness loads files from, or a single file. */
  shape: "dir" | "file";
  /** How agent-audit names a file in it (`skill`, `Codex skill`, `slash-command`). */
  label?: string;
  /** In a rule directory, the file-name ending the harness loads (`.mdc`, `.instructions.md`). */
  suffix?: string;
  /** In an MCP config, the key servers sit under (`mcpServers`, `servers`, `mcp`, `mcp_servers`). */
  key?: string;
  /** Readers that should read this path and do not yet; each is named, never silent. */
  unread?: readonly HarnessReader[];
  /** Words shown after the harness name where the path is named as unread. */
  note?: string;
  /** The vendor document read, with the date, or `unverified: <why>`. */
  source: string;
}

const CLAUDE_SKILLS = "code.claude.com/docs/en/skills (read 2026-12-05)";
const CLAUDE_MEMORY = "code.claude.com/docs/en/memory (read 2026-12-05)";
const CLAUDE_MCP = "code.claude.com/docs/en/mcp (read 2026-12-05)";
const CLAUDE_HOOKS = "code.claude.com/docs/en/hooks";
const CLAUDE_PLUGINS = "code.claude.com/docs/en/plugins-reference";
const CODEX_AGENTS_MD = "developers.openai.com/codex/guides/agents-md";
const CODEX_SKILLS = "learn.chatgpt.com/docs/build-skills (read 2026-12-05)";
const CODEX_MCP = "learn.chatgpt.com/docs/extend/mcp (read 2026-12-05)";
const CODEX_HOOKS = "unverified: Codex hooks docs not re-read; same shape as Claude Code's hooks";
const GROK_SKILLS = "docs.grok.com/build/agents-window/skills (read 2026-12-05)";
const COPILOT_SKILLS =
  "docs.github.com/en/copilot/concepts/agents/about-agent-skills (read 2026-12-05)";
const COPILOT_HOOKS = "docs.github.com/en/copilot/reference/hooks-configuration (read 2026-12-10)";
const COPILOT_INSTRUCTIONS =
  "docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions (read 2026-12-05)";

const AGY_MCP = "antigravity.google/docs/mcp (read 2026-12-11)";
const AGY_SKILLS = "antigravity.google/docs/skills (read 2026-12-11)";
const AGY_SETTINGS = "antigravity.google/docs/settings (read 2026-12-11)";

/** Gemini CLI's custom commands are TOML whose `!{…}` runs shell: reading them is its own decision. */
const COMMANDS_UNREAD: readonly HarnessReader[] = ["agent-audit", "triage-instructions"];

type Spec = Omit<HarnessPath, "harness" | "surface" | "base" | "parts">;

const p = (
  harness: string,
  surface: HarnessSurface,
  base: HarnessBase,
  path: string,
  spec: Spec,
): HarnessPath => ({ harness, surface, base, parts: path.split("/"), ...spec });

/** The table. Order is the order readers report in, Claude Code first. */
export const HARNESS_PATHS: readonly HarnessPath[] = [
  // Claude Code
  p("Claude Code", "instructions", "project", "CLAUDE.md", {
    shape: "file",
    source: CLAUDE_MEMORY,
  }),
  p("Claude Code", "instructions", "project", "CLAUDE.local.md", {
    shape: "file",
    source: CLAUDE_MEMORY,
  }),
  p("Claude Code", "instructions", "home", ".claude/CLAUDE.md", {
    shape: "file",
    source: CLAUDE_MEMORY,
  }),
  p("Claude Code", "skills", "project", ".claude/skills", {
    shape: "dir",
    source: CLAUDE_SKILLS,
    label: "skill",
  }),
  p("Claude Code", "skills", "home", ".claude/skills", {
    shape: "dir",
    source: CLAUDE_SKILLS,
    label: "user skill",
  }),
  p("Claude Code", "commands", "project", ".claude/commands", {
    shape: "dir",
    source: CLAUDE_SKILLS,
    label: "slash-command",
  }),
  p("Claude Code", "commands", "home", ".claude/commands", {
    shape: "dir",
    source: CLAUDE_SKILLS,
    label: "user command",
  }),
  p("Claude Code", "agents", "project", ".claude/agents", {
    shape: "dir",
    source: "code.claude.com/docs/en/sub-agents",
    label: "subagent",
  }),
  p("Claude Code", "agents", "home", ".claude/agents", {
    shape: "dir",
    source: "code.claude.com/docs/en/sub-agents",
    label: "user subagent",
  }),
  p("Claude Code", "rules", "project", ".claude/rules", {
    shape: "dir",
    source: CLAUDE_MEMORY,
    label: "rule",
    suffix: ".md",
  }),
  p("Claude Code", "rules", "home", ".claude/rules", {
    shape: "dir",
    source: CLAUDE_MEMORY,
    label: "user rule",
    suffix: ".md",
  }),
  p("Claude Code", "plugins", "project", ".claude/plugins", {
    shape: "dir",
    source: CLAUDE_PLUGINS,
    label: "plugin",
  }),
  p("Claude Code", "mcp", "project", ".mcp.json", {
    shape: "file",
    source: CLAUDE_MCP,
    key: "mcpServers",
  }),
  // `.claude.json` at a project root is read in case one is committed; Claude Code keeps its own in
  // the home directory (below).
  p("Claude Code", "mcp", "project", ".claude.json", {
    shape: "file",
    source: `unverified at project level: ${CLAUDE_MCP} names ~/.claude.json`,
    key: "mcpServers",
  }),
  p("Claude Code", "hooks", "project", ".claude/settings.json", {
    shape: "file",
    source: CLAUDE_HOOKS,
  }),
  p("Claude Code", "hooks", "project", ".claude/settings.local.json", {
    shape: "file",
    source: CLAUDE_HOOKS,
  }),
  p("Claude Code", "hooks", "home", ".claude/settings.json", {
    shape: "file",
    source: CLAUDE_HOOKS,
  }),
  // Local scope sits under `projects["<path>"].mcpServers`, user scope under top-level `mcpServers`.
  p("Claude Code", "mcp", "home", ".claude.json", {
    shape: "file",
    source: CLAUDE_MCP,
    key: "mcpServers",
  }),

  // Codex
  p("Codex", "instructions", "project", "AGENTS.md", { shape: "file", source: CODEX_AGENTS_MD }),
  p("Codex", "instructions", "project", "AGENTS.override.md", {
    shape: "file",
    source: CODEX_AGENTS_MD,
  }),
  p("Codex", "instructions", "codex-home", "AGENTS.override.md", {
    shape: "file",
    source: CODEX_AGENTS_MD,
  }),
  p("Codex", "instructions", "codex-home", "AGENTS.md", { shape: "file", source: CODEX_AGENTS_MD }),
  p("Codex", "skills", "project", ".agents/skills", {
    shape: "dir",
    source: CODEX_SKILLS,
    label: "Codex skill",
  }),
  p("Codex", "skills", "project", ".codex/skills", {
    shape: "dir",
    source: "unverified: where older Codex versions installed skills",
    label: "Codex skill",
  }),
  p("Codex", "skills", "home", ".agents/skills", {
    shape: "dir",
    source: CODEX_SKILLS,
    label: "Codex user skill",
  }),
  p("Codex", "skills", "codex-home", "skills", {
    shape: "dir",
    source: "unverified: where older Codex versions installed user skills",
    label: "Codex user skill",
  }),
  p("Codex", "agents", "project", ".codex/agents", {
    shape: "dir",
    source: "developers.openai.com/codex/subagents",
    label: "Codex subagent",
  }),
  p("Codex", "agents", "codex-home", "agents", {
    shape: "dir",
    source: "developers.openai.com/codex/subagents",
    label: "Codex user subagent",
  }),
  p("Codex", "mcp", "project", ".codex/config.toml", {
    shape: "file",
    source: `${CODEX_MCP}; hooks too`,
    key: "mcp_servers",
  }),
  p("Codex", "mcp", "project", ".codex/config.json", {
    shape: "file",
    source: "unverified: an older Codex config name",
    key: "mcp_servers",
    unread: ["agent-sbom"],
  }),
  p("Codex", "hooks", "project", ".codex/hooks.json", { shape: "file", source: CODEX_HOOKS }),
  p("Codex", "hooks", "codex-home", "hooks.json", { shape: "file", source: CODEX_HOOKS }),
  p("Codex", "mcp", "codex-home", "config.toml", {
    shape: "file",
    source: CODEX_MCP,
    key: "mcp_servers",
  }),

  // Cursor (cursor.com/docs/context/skills redirects to Grok Build's docs, which cover both)
  p("Cursor", "instructions", "project", ".cursorrules", {
    shape: "file",
    source: "unverified: kit writes it; Cursor's current docs no longer list it",
  }),
  p("Cursor", "rules", "project", ".cursor/rules", {
    shape: "dir",
    source: "unverified: cursor.com/docs/context/rules, not re-read",
    label: "Cursor rule",
    suffix: ".mdc",
  }),
  p("Cursor", "skills", "project", ".cursor/skills", {
    shape: "dir",
    source: GROK_SKILLS,
    label: "Cursor skill",
  }),
  p("Cursor", "skills", "home", ".cursor/skills", {
    shape: "dir",
    source: GROK_SKILLS,
    label: "Cursor user skill",
  }),
  p("Cursor", "mcp", "project", ".cursor/mcp.json", {
    shape: "file",
    source: "unverified: cursor.com/docs/context/mcp, not re-read",
    key: "mcpServers",
  }),
  p("Cursor", "hooks", "project", ".cursor/hooks.json", {
    shape: "file",
    source: "unverified: cursor.com/docs/agent/hooks, not re-read",
  }),

  // Grok Build's terminal UI
  p("Grok", "skills", "project", ".grok/skills", {
    shape: "dir",
    source: GROK_SKILLS,
    label: "Grok skill",
  }),
  p("Grok", "skills", "home", ".grok/skills", {
    shape: "dir",
    source: GROK_SKILLS,
    label: "Grok user skill",
  }),

  // Gemini CLI
  p("Gemini CLI", "instructions", "project", "GEMINI.md", {
    shape: "file",
    source: "geminicli.com/docs/cli/gemini-md",
  }),
  p("Gemini CLI", "skills", "project", ".gemini/skills", {
    shape: "dir",
    source: "geminicli.com/docs/cli/skills (read 2026-12-05)",
    label: "Gemini skill",
  }),
  p("Gemini CLI", "skills", "home", ".gemini/skills", {
    shape: "dir",
    source: "geminicli.com/docs/cli/skills (read 2026-12-05)",
    label: "Gemini user skill",
  }),
  p("Gemini CLI", "mcp", "project", ".gemini/settings.json", {
    shape: "file",
    source: "geminicli.com/docs/get-started/configuration; hooks too",
    key: "mcpServers",
    unread: ["agent-sbom"],
  }),
  // A TOML `prompt` where `!{…}` runs a shell command while the prompt is built.
  p("Gemini CLI", "commands", "project", ".gemini/commands", {
    shape: "dir",
    source: "geminicli.com/docs/cli/custom-commands",
    suffix: ".toml",
    note: "custom commands; `!{…}` in one runs shell",
    unread: COMMANDS_UNREAD,
  }),
  p("Gemini CLI", "commands", "home", ".gemini/commands", {
    shape: "dir",
    source: "geminicli.com/docs/cli/custom-commands",
    suffix: ".toml",
    note: "user custom commands; `!{…}` in one runs shell",
    unread: ["agent-audit-user"],
  }),

  // OpenCode
  p("OpenCode", "skills", "project", ".opencode/skills", {
    shape: "dir",
    source: "opencode.ai/docs/skills (read 2026-12-05)",
    label: "OpenCode skill",
  }),
  p("OpenCode", "skills", "home", ".config/opencode/skills", {
    shape: "dir",
    source: "opencode.ai/docs/skills (read 2026-12-05)",
    label: "OpenCode user skill",
  }),
  p("OpenCode", "mcp", "project", "opencode.json", {
    shape: "file",
    source: "opencode.ai/docs/mcp-servers",
    key: "mcp",
    unread: ["agent-sbom"],
  }),
  p("OpenCode", "mcp", "project", "opencode.jsonc", {
    shape: "file",
    source: "opencode.ai/docs/mcp-servers",
    key: "mcp",
    unread: ["agent-sbom"],
  }),
  p("OpenCode", "plugins", "project", ".opencode/plugin", {
    shape: "dir",
    source: "opencode.ai/docs/plugins",
    label: "OpenCode plugin",
  }),

  // GitHub Copilot
  p("GitHub Copilot", "instructions", "project", ".github/copilot-instructions.md", {
    shape: "file",
    source: COPILOT_INSTRUCTIONS,
  }),
  p("GitHub Copilot", "rules", "project", ".github/instructions", {
    shape: "dir",
    label: "Copilot instruction",
    source: COPILOT_INSTRUCTIONS,
    suffix: ".instructions.md",
  }),
  p("GitHub Copilot", "rules", "project", ".github/prompts", {
    shape: "dir",
    label: "Copilot prompt",
    source: "code.visualstudio.com/docs/copilot/customization/prompt-files (read 2026-12-05)",
    suffix: ".prompt.md",
  }),
  p("GitHub Copilot", "skills", "project", ".github/skills", {
    shape: "dir",
    source: COPILOT_SKILLS,
    label: "Copilot skill",
  }),
  p("GitHub Copilot", "skills", "home", ".copilot/skills", {
    shape: "dir",
    source: COPILOT_SKILLS,
    label: "Copilot user skill",
  }),
  // Copilot CLI hooks. kit writes its gate to .github/hooks/kit-install-gate.json
  // (src/agent-gate-copilot.ts); a hook timeout fails open, even for preToolUse.
  p("GitHub Copilot", "hooks", "project", ".github/hooks", {
    shape: "dir",
    source: COPILOT_HOOKS,
    label: "Copilot hook",
    suffix: ".json",
    unread: ["agent-audit"],
  }),
  p("GitHub Copilot", "hooks", "home", ".copilot/hooks", {
    shape: "dir",
    source: COPILOT_HOOKS,
    label: "Copilot user hook",
    suffix: ".json",
    unread: ["agent-audit-user"],
  }),
  p("GitHub Copilot", "mcp", "project", ".vscode/mcp.json", {
    shape: "file",
    source: "unverified: code.visualstudio.com/docs/copilot/customization/mcp-servers, not re-read",
    key: "servers",
  }),

  // Cline: `kit agent-config` writes a `.clinerules` file; Cline's docs now describe a folder.
  p("Cline", "instructions", "project", ".clinerules", {
    shape: "file",
    source:
      "unverified: kit writes it (AGENT_TARGETS); docs.cline.bot/features/cline-rules (read 2026-12-05) describes the folder",
  }),
  p("Cline", "rules", "project", ".clinerules", {
    shape: "dir",
    label: "Cline rule",
    source: "docs.cline.bot/features/cline-rules (read 2026-12-05)",
    suffix: ".md",
  }),

  // Windsurf (docs.windsurf.com now redirects to Devin's docs, which import these paths)
  p("Windsurf", "instructions", "project", ".windsurfrules", {
    shape: "file",
    source: "docs.devin.ai/desktop/cascade/memories (read 2026-12-05)",
  }),
  p("Windsurf", "rules", "project", ".windsurf/rules", {
    shape: "dir",
    label: "Windsurf rule",
    source: "docs.devin.ai/desktop/cascade/memories (read 2026-12-05)",
    suffix: ".md",
  }),

  // Roo Code
  p("Roo Code", "rules", "project", ".roo/rules", {
    shape: "dir",
    label: "Roo Code rule",
    source: "roocodeinc.github.io/Roo-Code/features/custom-instructions (read 2026-12-05)",
    suffix: ".md",
  }),

  // Kiro
  p("Kiro", "rules", "project", ".kiro/steering", {
    shape: "dir",
    label: "Kiro steering file",
    source: "kiro.dev/docs/steering (read 2026-12-05)",
    suffix: ".md",
  }),

  // Augment
  p("Augment", "instructions", "project", ".augment-guidelines", {
    shape: "file",
    source: "docs.augmentcode.com/setup-augment/guidelines (read 2026-12-05)",
  }),

  // Factory Droid: Claude Code's hook shape; kit writes its own Droid gate here.
  p("Factory Droid", "hooks", "project", ".factory/hooks.json", {
    shape: "file",
    source: "unverified: docs.factory.ai hooks reference, not re-read",
  }),

  // Antigravity: kit installs `--format antigravity` hooks and gates `agy plugin install`;
  // project plugins live under `.antigravity-plugin/` (observed in alibaba/open-code-review).
  p("Antigravity", "plugins", "project", ".antigravity-plugin", {
    shape: "dir",
    label: "Antigravity plugin",
    source:
      "github.com/alibaba/open-code-review (.antigravity-plugin/plugin.json, install-local.sh; read 2026-12-10)",
  }),
  // Antigravity at user level (App, IDE and CLI share `~/.gemini/config`). Mitos's paths
  // (kit-research `mitos-vs-kit`) were checked against Antigravity's own docs; its
  // `~/.gemini/config/config.json` `globalPermissionGrants` is not in them and has no row.
  p("Antigravity", "mcp", "home", ".gemini/config/mcp_config.json", {
    shape: "file",
    source: `${AGY_MCP}; JSON, servers under mcpServers`,
    key: "mcpServers",
  }),
  p("Antigravity", "skills", "home", ".gemini/config/skills", {
    shape: "dir",
    source: AGY_SKILLS,
    label: "Antigravity user skill",
  }),
  p("Antigravity", "skills", "home", ".gemini/antigravity/skills", {
    shape: "dir",
    source: `${AGY_SKILLS}; the IDE's legacy folder`,
    label: "Antigravity user skill",
  }),
  p("Antigravity", "hooks", "home", ".gemini/config/hooks.json", {
    shape: "file",
    source: AGY_SETTINGS,
    note: "global hooks",
    unread: ["agent-audit-user"],
  }),
  p("Antigravity", "permissions", "home", ".gemini/antigravity-cli/settings.json", {
    shape: "file",
    source:
      "antigravity.google/docs/permissions (read 2026-12-11); CLI only, permissions allow/ask/deny",
    note: "CLI permission rules",
    unread: ["agent-audit-user"],
  }),

  // Kimi Code: project plugins live under `.kimi-plugin/` (observed in alibaba/open-code-review).
  p("Kimi", "plugins", "project", ".kimi-plugin", {
    shape: "dir",
    label: "Kimi plugin",
    source: "github.com/alibaba/open-code-review (.kimi-plugin/plugin.json; read 2026-12-10)",
  }),
];

/** The readers each surface is meant for, per base. */
const READERS: Record<HarnessSurface, { project: HarnessReader[]; user: HarnessReader[] }> = {
  instructions: { project: ["triage-instructions"], user: ["agent-audit-user"] },
  skills: {
    project: ["agent-audit", "triage-instructions", "skill-posture", "agent-sbom", "install-gate"],
    user: ["agent-audit-user", "skill-posture", "install-gate"],
  },
  rules: { project: ["agent-audit", "triage-instructions"], user: ["agent-audit-user"] },
  commands: { project: ["agent-audit", "triage-instructions"], user: ["agent-audit-user"] },
  agents: { project: ["agent-audit", "triage-instructions"], user: ["agent-audit-user"] },
  plugins: { project: ["agent-audit"], user: [] },
  mcp: { project: ["agent-audit", "agent-sbom"], user: ["agent-audit-user"] },
  hooks: { project: ["agent-audit"], user: ["agent-audit-user"] },
  permissions: { project: [], user: ["agent-audit-user"] },
};

/** The readers meant to read `path`. Pure. */
export function readersOf(path: HarnessPath): readonly HarnessReader[] {
  const r = READERS[path.surface];
  return path.base === "project" ? r.project : r.user;
}

/** True when `reader` is meant to read `path` and does. Pure. */
export function readsPath(reader: HarnessReader, path: HarnessPath): boolean {
  return readersOf(path).includes(reader) && !(path.unread ?? []).includes(reader);
}

export interface HarnessFilter {
  surface?: HarnessSurface | readonly HarnessSurface[];
  base?: HarnessBase | readonly HarnessBase[];
  shape?: "dir" | "file";
}

function matches(path: HarnessPath, filter: HarnessFilter): boolean {
  const has = <T>(want: T | readonly T[] | undefined, v: T) =>
    want === undefined || (Array.isArray(want) ? want.includes(v) : want === v);
  return (
    has(filter.surface, path.surface) &&
    has(filter.base, path.base) &&
    (filter.shape === undefined || filter.shape === path.shape)
  );
}

/** Every table path that matches `filter`. Pure. */
export function harnessPaths(filter: HarnessFilter = {}): HarnessPath[] {
  return HARNESS_PATHS.filter((h) => matches(h, filter));
}

/** The paths `reader` reads, in table order. Pure. */
export function pathsReadBy(reader: HarnessReader, filter: HarnessFilter = {}): HarnessPath[] {
  return harnessPaths(filter).filter((h) => readsPath(reader, h));
}

/** The paths `reader` is meant to read and does not yet. Pure. */
export function pathsUnreadBy(reader: HarnessReader, filter: HarnessFilter = {}): HarnessPath[] {
  return harnessPaths(filter).filter((h) => readersOf(h).includes(reader) && !readsPath(reader, h));
}

/**
 * True when no reader opens what `path` holds: the install gate only gates copies into a folder.
 * Such a path is named as present-but-unread wherever it exists. Pure.
 */
export function unreadByAll(path: HarnessPath): boolean {
  const readers = readersOf(path).filter((r) => r !== "install-gate");
  return readers.length > 0 && !readers.some((r) => readsPath(r, path));
}

/** The table paths matching `filter` that no reader opens. Pure. */
export function unreadPaths(filter: HarnessFilter = {}): HarnessPath[] {
  return harnessPaths(filter).filter(unreadByAll);
}

/** `<shown> (<harness>[ <note>])`, how an unread path is named. Pure. */
export function unreadLabel(path: HarnessPath, codexShown?: string): string {
  return `${shownPath(path, codexShown)} (${path.harness}${path.note ? ` ${path.note}` : ""})`;
}

/** A path as shown: `.claude/skills`, `~/.claude/skills` or `$CODEX_HOME/skills`. Pure. */
export function shownPath(path: HarnessPath, codexShown = "~/.codex"): string {
  const rel = path.parts.join("/");
  if (path.base === "project") return rel;
  return path.base === "home" ? `~/${rel}` : `${codexShown}/${rel}`;
}

/** The repo-relative POSIX path of a project entry. Pure. */
export function projectRel(path: HarnessPath): string {
  return path.parts.join("/");
}
