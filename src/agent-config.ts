import { readFile, writeFile, mkdir, readdir, stat } from "node:fs/promises";
import {
  closeSync,
  existsSync,
  fstatSync,
  openSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { resolve, dirname, join, isAbsolute, sep } from "node:path";
import { gateSettingsFile, preToolUseGateObservations } from "./gate-settings.js";
import {
  GATE_BASH_MATCHER,
  GATE_EGRESS_MATCHER,
  widenGateBashMatchers,
  widenGateEgressMatchers,
} from "./gate-bash-matcher.js";
import { addMcpGateGroups } from "./agent-config-mcp-gate.js";
import { ensureKitWrapper, kitWrapperPath } from "./kit-wrapper.js";
import { ORCHESTRATION_MCP_MATCHER } from "./orchestration-mcp-tools.js";
import {
  claudeCodeVersion,
  wireSkillShellGate,
  type SkillShellWiring,
} from "./skill-shell-gate.js";
import { portableGateCommand, portableGatesMode } from "./portable-gate.js";
import { IMPORT_DEPTH, resolveImports } from "./utils/instruction-imports.js";
import { gateAwareInstruction } from "./agent-instruction-block.js";
import { replaceBlock } from "./agent-block-segments.js";
import { writeAgentsImport } from "./agent-block-agents-import.js";
import {
  GATE_SUBCOMMANDS,
  commandIncludesSubcommand,
  expandHomePath,
  gateCommandProblemReport,
} from "./agent-config-hook-liveness.js";
import type { FindingSource } from "./reported-source-evidence.js";
import {
  isKitGateCommand,
  kitGateInvocation,
  kitSubcommandInvocation,
} from "./kit-gate-command.js";
import type { HookInstallResult } from "./agent-gate-installers.js";
export {
  ANTIGRAVITY_HOOK_NAME,
  GEMINI_TRUST_NOTICE,
  installInstallGateAntigravity,
  installInstallGateCline,
  installInstallGateGemini,
  installInstallGateOpenCode,
} from "./agent-gate-contracts.js";
export { kitGateInvocation, kitSubcommandInvocation } from "./kit-gate-command.js";
export type { HookInstallResult } from "./agent-gate-installers.js";
export {
  installInstallGateAmazonQ,
  installInstallGateCursor,
  installInstallGateDroid,
  installInstallGateKiro,
} from "./agent-gate-installers.js";
import {
  installInstallGateAmazonQ,
  installInstallGateCursor,
  installInstallGateDroid,
  installInstallGateKiro,
} from "./agent-gate-installers.js";
import {
  installInstallGateAntigravity,
  installInstallGateCline,
  installInstallGateGemini,
  installInstallGateOpenCode,
} from "./agent-gate-contracts.js";
export { renderOpenCodeInstallGate } from "./opencode-gate.js";
import { installInstallGateCopilot } from "./agent-gate-copilot.js";
import type { kitConfig } from "./config.js";

/**
 * Teach the coding agent to use kit.
 *
 * `kit setup` only writes `.kit.toml` — it does not tell Claude Code / Codex /
 * Cursor / Cline to actually *run* kit. This module injects a small, managed
 * instruction block into the agent's rules file so the agent runs `kit check`,
 * triages dependencies before install, and resolves secrets via the vault.
 *
 * Safety: this only writes plain text the agent reads — it never registers an
 * executable hook (that's a separate, more invasive opt-in). The block is
 * delimited by BEGIN/END markers and is idempotent: re-running updates the
 * block in place and never touches anything outside the markers.
 */

export const KIT_BLOCK_BEGIN =
  "<!-- BEGIN kit (managed block — edit outside the markers, not inside) -->";
export const KIT_BLOCK_END = "<!-- END kit -->";
export const USER_RULES_BLOCK_BEGIN = "<!-- BEGIN kit user rules (managed) -->";
export const USER_RULES_BLOCK_END = "<!-- END kit user rules -->";
export const USER_RULES_DEFAULT_MAX_LINES = 120;
export const USER_RULES_DEFAULT_MAX_BYTES = 12_000;

/** The canonical "use kit" instruction. Kept short on purpose — agents read it
 *  every turn, so it states the rules, not the rationale. Rules that have gained a
 *  DETERMINISTIC enforcement layer (hooks/gates) are stated as facts, not asks —
 *  prose only advises, so each rule migrates out of this block once its gate ships
 *  on every harness that reads the file (statusline → session-start injection;
 *  triage → gate-bash; elevation → enforced in the CLI itself). The .env secrets
 *  line stays: gate-env is wired for Claude Code only. */
/**
 * The block kit writes into downstream projects' always-loaded instruction
 * files (CLAUDE.md / AGENTS.md / ...). Index, not encyclopedia: every request
 * pays for these tokens, so each line must survive the test "would removing it
 * cause mistakes?" — commands the agent cannot guess and would otherwise skip.
 * A line gets ZERO prose here only when every harness that reads the file has
 * that line's gate wired, or the CLI itself enforces it (the gate teaches the
 * agent at exactly the moment it matters, deterministically). That's why the
 * old hook-architecture paragraph and the `kit auth elevate` line are gone.
 * The current example of a kept line is `.env*` under Secrets: gate-env enforces it
 * on Claude Code (installEnvWriteGate); `gateAwareInstruction` drops the `.env*`
 * prose on CLAUDE.md when `gate-env` is wired and keeps it on ungated harnesses.
 */
export const KIT_INSTRUCTION = `## kit

This repo is managed by [kit](https://github.com/sandstream/kit) (env, secrets, security gates). Hooks enforce the hard rules; what you need to know:

- If \`kit\` is missing (fresh clone/machine): \`npm i -g sandstream-kit\`, then continue below.
- Start: \`kit check\` — on \`fail\`, run \`kit fix\`, then re-check.
- Prior decisions: \`kit memory search "<query>"\` (cross-session, cross-agent).
- Secrets: \`kit secrets\` (vault-backed); placeholders go in \`.env.example\`, never write a secret value into \`.env*\` yourself.
- Deploy env: \`[deploy]\` declares required platform key names; \`kit check --category deploy\` diffs remote names without reading values.
- Deps the install gate hasn't covered (git repos, URLs, vendored code): \`kit triage repo <target>\` first.
- After a batch of edits: \`kit check --category security\`; halt and surface findings on \`fail\`.
- Local services you start (containers, Supabase, dev servers): \`kit services add <name> --kind <k> --ref <r>\` right after, \`kit services stop <name>\` when done.
- Everything else: \`kit --help\` — the commands are self-documenting.
- This block is kit's text, and \`kit agent-config\` writes it back. Put the project's own rules outside it.`;

export interface UserRulesProfile {
  source: string;
  text: string;
  lineCount: number;
  byteCount: number;
  warnings: string[];
}

export interface UserRulesLoadResult {
  profile: UserRulesProfile | null;
  warnings: string[];
  error?: string;
}

function countLines(text: string): number {
  if (text.length === 0) return 0;
  return text.replace(/\r\n/g, "\n").split("\n").length;
}

function userRulesLooksGateable(text: string): number {
  const gateWords =
    /\b(must|never|always|required|forbid|forbidden|require|shall)\b|\b(ska|måste|alltid|aldrig|förbjud)\b/i;
  return text
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((line) => gateWords.test(line)).length;
}

async function readUserRulesSource(source: string, cwd: string): Promise<string> {
  const expanded = expandHomePath(source);
  const path = isAbsolute(expanded) ? expanded : resolve(cwd, expanded);
  const info = await stat(path);
  if (!info.isDirectory()) return readFile(path, "utf-8");

  const entries = await readdir(path, { withFileTypes: true });
  const mdFiles = entries
    .filter((entry) => entry.isFile() && entry.name.endsWith(".md"))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b));
  const parts: string[] = [];
  for (const name of mdFiles) {
    const body = (await readFile(join(path, name), "utf-8")).trim();
    if (body) parts.push(body);
  }
  return parts.join("\n\n");
}

export async function loadUserRulesProfile(
  config: kitConfig | undefined,
  cwd: string = process.cwd(),
): Promise<UserRulesLoadResult> {
  const cfg = config?.agent_config?.user_rules;
  if (!cfg?.enabled) return { profile: null, warnings: [] };
  if (!cfg.source) {
    return {
      profile: null,
      warnings: [],
      error: "[agent_config.user_rules] enabled=true requires source",
    };
  }

  let text: string;
  try {
    text = (await readUserRulesSource(cfg.source, cwd)).trim();
  } catch (err) {
    return {
      profile: null,
      warnings: [],
      error: `could not read user rules source ${cfg.source}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const lineCount = countLines(text);
  const byteCount = Buffer.byteLength(text, "utf-8");
  const maxLines = cfg.max_lines ?? USER_RULES_DEFAULT_MAX_LINES;
  const maxBytes = cfg.max_bytes ?? USER_RULES_DEFAULT_MAX_BYTES;
  if (lineCount > maxLines || byteCount > maxBytes) {
    return {
      profile: null,
      warnings: [],
      error: `user rules source ${cfg.source} is too large (${lineCount} line(s), ${byteCount} byte(s); max ${maxLines} line(s), ${maxBytes} byte(s))`,
    };
  }

  const warnings: string[] = [];
  const gateable = userRulesLooksGateable(text);
  if (gateable > 0) {
    warnings.push(
      `${cfg.source} has ${gateable} gate-like line(s); deterministic house rules belong in .kit/standards.d when possible.`,
    );
  }

  return {
    profile: { source: cfg.source, text, lineCount, byteCount, warnings },
    warnings,
  };
}

export function buildKitInstruction(
  userRules?: UserRulesProfile | null,
  base = KIT_INSTRUCTION,
): string {
  if (!userRules?.text) return base;
  return `${base}\n\n${USER_RULES_BLOCK_BEGIN}\n\n## Personal Profile\n\n${userRules.text}\n\n${USER_RULES_BLOCK_END}`;
}

export interface AgentTarget {
  /** Agent/tool name for display. */
  agent: string;
  /** Rules file, relative to project root. */
  file: string;
}

/** Rules file per agent. CLAUDE.md / AGENTS.md are the common cross-tool ones;
 *  Cursor and Cline read their own dotfiles. */
export const AGENT_TARGETS: AgentTarget[] = [
  { agent: "Claude Code", file: "CLAUDE.md" },
  { agent: "Codex", file: "AGENTS.md" },
  { agent: "Cursor", file: ".cursorrules" },
  { agent: "Cline", file: ".clinerules" },
  { agent: "Copilot", file: ".github/copilot-instructions.md" },
  // Gemini CLI reads GEMINI.md — kit already indexes/gates Gemini but never wrote
  // its rules file (only status-checked it), so this closes that gap.
  { agent: "Gemini CLI", file: "GEMINI.md" },
  // Augment reads a root .augment-guidelines file (applies to all Agent/Chat sessions).
  { agent: "Augment", file: ".augment-guidelines" },
];

/**
 * Which agents look present in this project. Presence = the rules file already
 * exists OR a tool-specific marker dir/file is there. When nothing matches we
 * fall back to the two portable defaults (CLAUDE.md + AGENTS.md) so a fresh
 * project still gets wired.
 */
export function detectAgentTargets(cwd: string = process.cwd()): AgentTarget[] {
  const present = AGENT_TARGETS.filter((t) => {
    if (existsSync(resolve(cwd, t.file))) return true;
    switch (t.agent) {
      case "Claude Code":
        return existsSync(resolve(cwd, ".claude"));
      case "Codex":
        // AGENTS.md is the shared cross-tool rules file: Codex AND OpenCode both
        // read it, so an OpenCode-only project (opencode.json / .opencode, no
        // .codex) should still wire its block into AGENTS.md.
        // AGENTS.md is the Linux-Foundation cross-tool standard: Codex, OpenCode,
        // Factory Droid (.factory), AWS Kiro (.kiro) and Kilo Code (.kilocode/.kilo/
        // kilo.jsonc — reads AGENTS.md primary, CLAUDE.md compat) all consume it,
        // so any of their marker dirs should wire the block into AGENTS.md.
        return (
          existsSync(resolve(cwd, ".codex")) ||
          existsSync(resolve(cwd, ".opencode")) ||
          existsSync(resolve(cwd, "opencode.json")) ||
          existsSync(resolve(cwd, "opencode.jsonc")) ||
          existsSync(resolve(cwd, ".kiro")) ||
          existsSync(resolve(cwd, ".factory")) ||
          existsSync(resolve(cwd, ".kilocode")) ||
          existsSync(resolve(cwd, ".kilo")) ||
          existsSync(resolve(cwd, "kilo.jsonc"))
        );
      case "Cursor":
        return existsSync(resolve(cwd, ".cursor"));
      case "Gemini CLI":
        return existsSync(resolve(cwd, ".gemini"));
      case "Augment":
        return existsSync(resolve(cwd, ".augment"));
      case "Copilot":
        // GitHub Copilot (VS Code / Visual Studio) reads
        // `.github/copilot-instructions.md`. The file check above covers an
        // existing one; a `.vscode/` dir marks a VS Code project where Copilot
        // is the likely agent, so wire it there too.
        return existsSync(resolve(cwd, ".vscode"));
      default:
        return false;
    }
  });
  if (present.length > 0) return present;
  return AGENT_TARGETS.filter((t) => t.file === "CLAUDE.md" || t.file === "AGENTS.md");
}

/**
 * Insert or update the managed kit block in `content`. Pure string transform —
 * no I/O — so it's trivially testable.
 *
 * - No existing block → append (with a blank-line separator if the file is non-empty):
 *   `created` for an empty file, `appended` when the file already had content of its own.
 * - Existing block → replace just kit's own text, preserving everything else. A block with a lost
 *   marker, or a second copy, becomes one whole block again (`agent-block-segments.ts`).
 */
export function upsertKitBlock(
  content: string,
  userRules?: UserRulesProfile | null,
  agentNote?: string,
  baseInstruction: string = KIT_INSTRUCTION,
): {
  next: string;
  action: "created" | "appended" | "updated" | "unchanged";
} {
  const instr = buildKitInstruction(userRules, baseInstruction);
  const body = agentNote ? `${instr}\n\n${agentNote}` : instr;
  const block = `${KIT_BLOCK_BEGIN}\n\n${body}\n\n${KIT_BLOCK_END}`;
  const next = replaceBlock(content, block, [body, KIT_INSTRUCTION]);
  if (next !== null) return { next, action: next === content ? "unchanged" : "updated" };

  const sep =
    content.length === 0
      ? ""
      : content.endsWith("\n\n")
        ? ""
        : content.endsWith("\n")
          ? "\n"
          : "\n\n";
  return {
    next: content + sep + block + "\n",
    action: content.length === 0 ? "created" : "appended",
  };
}

export interface AgentConfigResult {
  agent: string;
  file: string;
  action: "created" | "appended" | "updated" | "unchanged" | "failed";
  detail: string;
}

export interface WriteAgentConfigOptions {
  userRules?: UserRulesProfile | null;
}

/**
 * The file the block goes in. Cline reads `.clinerules` as one file or as a folder of rule files,
 * and kit's own Cline gate creates the folder (`.clinerules/hooks/`), so a folder gets `kit.md`.
 */
export function rulesFileIn(cwd: string, file: string): string {
  try {
    if (statSync(resolve(cwd, file)).isDirectory()) return join(file, "kit.md");
  } catch {
    // absent: the file is created
  }
  return file;
}

/** A regular rules file of at most 1 MB as text; null when larger or unreadable. Sized and read
 *  through one descriptor, so the file checked is the file read. */
function readRulesText(abs: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(abs, "r");
    const st = fstatSync(fd);
    return !st.isFile() || st.size > 1024 * 1024 ? null : readFileSync(fd, "utf-8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Where a target's block lives: its own rules file, or `via`, a target file it imports. */
export interface BlockCarrier {
  agent: string;
  /** The target's rules file (`rulesFileIn`). */
  file: string;
  /** The other target's rules file, `/`-separated, that this one imports and that holds the block. */
  via?: string;
}

/**
 * Which file carries kit's block for each target (kit-research `mitos-vs-kit`). A harness that
 * expands `@path` imports (Claude Code, Gemini CLI: `src/utils/instruction-imports.ts`) loads what
 * its rules file imports, so when `CLAUDE.md` is `@AGENTS.md` and `AGENTS.md` gets the block, the
 * block reaches Claude Code through the import: writing it into `CLAUDE.md` too loaded it twice.
 *
 * `via` is set only to a target file that imports no other target file itself, so two rules files
 * that import each other both keep the block. The reverse case, `AGENTS.md` importing `CLAUDE.md`,
 * keeps both: Codex and the other `AGENTS.md` readers expand no imports. Imports outside the
 * project are not followed.
 */
export function blockCarriers(cwd: string, targets: AgentTarget[]): BlockCarrier[] {
  const files = targets.map((t) => {
    const file = rulesFileIn(cwd, t.file);
    return { agent: t.agent, file, rel: file.split(sep).join("/") };
  });
  const rels = new Set(files.map((f) => f.rel));
  const reach = new Map(
    files.map((f) => {
      const depth = IMPORT_DEPTH[f.agent];
      const found = depth === undefined ? [] : resolveImports(cwd, f.rel, depth, readRulesText);
      return [f.rel, found.filter((r) => rels.has(r) && r !== f.rel)] as const;
    }),
  );
  return files.map(({ agent, file, rel }) => {
    const via = reach.get(rel)?.find((r) => (reach.get(r) ?? []).length === 0);
    return via === undefined ? { agent, file } : { agent, file, via };
  });
}

/** What happened to a rules file, said the way `kit agent-config` prints it. */
const BLOCK_DETAIL: Record<"created" | "appended" | "updated", (file: string) => string> = {
  created: (file) => `wrote kit block to ${file}`,
  appended: (file) => `appended kit block to ${file}`,
  updated: (file) => `updated kit block in ${file}`,
};

/** The result for a rules file that loads the block through an import. `imported`: kit wrote the import now. */
function importedResult(t: AgentTarget, via: string, imported: boolean): AgentConfigResult {
  const created = imported && t.file === "CLAUDE.md";
  const detail = `${t.file} imports ${via}, which carries the kit block`;
  return {
    ...t,
    action: created ? "created" : "unchanged",
    detail: created ? detail : `${detail}; ${t.file} left as is`,
  };
}

/**
 * Write the managed kit block into each detected agent's rules file.
 * Read-only mode refuses + audits before any write.
 */
export async function writeAgentConfig(
  cwd: string = process.cwd(),
  targets?: AgentTarget[],
  opts: WriteAgentConfigOptions = {},
): Promise<AgentConfigResult[]> {
  const { isReadOnlyMode, refuseWrite } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite("write-agent-config", {});
    return [{ agent: "all", file: "-", action: "failed", detail: refusal.reason }];
  }

  const chosen = targets ?? detectAgentTargets(cwd);
  const results: AgentConfigResult[] = [];
  // Before the carriers are read: with the import, AGENTS.md carries the block for Claude Code.
  const imported = await writeAgentsImport(cwd, chosen, KIT_INSTRUCTION);

  for (const carrier of blockCarriers(cwd, chosen)) {
    const t = { agent: carrier.agent, file: carrier.file };
    if (carrier.via !== undefined) {
      results.push(importedResult(t, carrier.via, imported));
      continue;
    }
    const path = resolve(cwd, t.file);
    let existing: string;
    try {
      existing = await readFile(path, "utf-8");
    } catch {
      existing = ""; // file absent — will be created
    }
    try {
      const base = gateAwareInstruction(KIT_INSTRUCTION, t.file, { cwd });
      const { next, action } = upsertKitBlock(existing, opts.userRules, undefined, base);
      if (action === "unchanged") {
        results.push({ agent: t.agent, file: t.file, action, detail: "kit block already current" });
        continue;
      }
      // Rules files can be nested (e.g. Copilot's `.github/copilot-instructions.md`);
      // create the parent dir. No-op for root-level targets.
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, next, "utf-8");
      results.push({
        agent: t.agent,
        file: t.file,
        action,
        detail: BLOCK_DETAIL[action](t.file),
      });
    } catch (err) {
      results.push({
        agent: t.agent,
        file: t.file,
        action: "failed",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return results;
}

/**
 * Merge `CONVENTIONS.md` into an `.aider.conf.yml` `read:` directive without a
 * YAML dependency. Idempotent (a mention of CONVENTIONS.md is a no-op) and
 * conservative: handles the common scalar (`read: X`) and block-list forms, but
 * refuses to text-edit a flow list (`read: [a, b]`) — it returns `manual:true`
 * so the caller can tell the user to add the entry by hand rather than risk
 * corrupting their YAML.
 */
export function mergeAiderRead(existing: string): {
  next: string;
  changed: boolean;
  manual?: boolean;
} {
  if (/CONVENTIONS\.md/.test(existing)) return { next: existing, changed: false };
  const lines = existing.split("\n");
  const readIdx = lines.findIndex((l) => /^read\s*:/.test(l));
  if (readIdx === -1) {
    const sep = existing.length && !existing.endsWith("\n") ? "\n" : "";
    return { next: existing + sep + "read:\n  - CONVENTIONS.md\n", changed: true };
  }
  const rhs = (lines[readIdx].match(/^read\s*:\s*(.*)$/)?.[1] ?? "").trim();
  if (rhs === "") {
    // Block list (or empty) follows — match the existing item indent if any.
    let indent = "  ";
    for (let i = readIdx + 1; i < lines.length; i++) {
      const m = lines[i].match(/^(\s*)-\s+/);
      if (m) {
        indent = m[1];
        break;
      }
      if (lines[i].trim() !== "" && !/^\s/.test(lines[i])) break; // next top-level key
    }
    lines.splice(readIdx + 1, 0, `${indent}- CONVENTIONS.md`);
    return { next: lines.join("\n"), changed: true };
  }
  if (rhs.startsWith("[")) return { next: existing, changed: false, manual: true };
  // Scalar value → promote to a two-item block list.
  const val = rhs.replace(/^["']|["']$/g, "");
  lines[readIdx] = `read:\n  - ${val}\n  - CONVENTIONS.md`;
  return { next: lines.join("\n"), changed: true };
}

/**
 * Aider commits with `git commit --no-verify` unless `git-commit-verify` is on
 * (Aider-AI/aider 5dc9490b, aider/args.py:491-496 default False, aider/repo.py:278-279), so kit's
 * git hooks never see its commits. `kit check` warns about it (check-aider-commit-verify.ts).
 */
export const AIDER_COMMIT_VERIFY_NOTE =
  "Aider: kit's git hooks run on your commits only with `git-commit-verify: true` in `.aider.conf.yml`. Without it, Aider commits with `--no-verify` and skips them.";

/**
 * Aider rules — a BESPOKE installer (not an `AGENT_TARGETS` row). Aider does NOT
 * auto-read any rules file, so dropping `CONVENTIONS.md` alone is a no-op. This
 * does TWO things idempotently: (1) writes the managed kit block into
 * `CONVENTIONS.md`, and (2) ensures `.aider.conf.yml` carries `read: CONVENTIONS.md`
 * so aider actually loads it. Detected via `.aider.conf.yml` /
 * `.aider.chat.history.md` / `.aider.input.history`.
 */
export async function installAiderRules(
  cwd: string = process.cwd(),
  userRules?: UserRulesProfile | null,
): Promise<AgentConfigResult> {
  const file = "CONVENTIONS.md";
  const { isReadOnlyMode, refuseWrite } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    const refusal = await refuseWrite("install-aider-rules", {});
    return { agent: "Aider", file, action: "failed", detail: refusal.reason };
  }
  const detected =
    existsSync(resolve(cwd, ".aider.conf.yml")) ||
    existsSync(resolve(cwd, ".aider.chat.history.md")) ||
    existsSync(resolve(cwd, ".aider.input.history"));
  if (!detected) {
    return { agent: "Aider", file, action: "unchanged", detail: "no Aider project detected" };
  }

  // (1) CONVENTIONS.md kit block.
  const convPath = resolve(cwd, file);
  let existing: string;
  try {
    existing = await readFile(convPath, "utf-8");
  } catch {
    existing = "";
  }
  const { next, action } = upsertKitBlock(existing, userRules, AIDER_COMMIT_VERIFY_NOTE);
  try {
    if (action !== "unchanged") await writeFile(convPath, next, "utf-8");
  } catch (err) {
    return {
      agent: "Aider",
      file,
      action: "failed",
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  // (2) .aider.conf.yml `read: CONVENTIONS.md` — the step that makes it non-no-op.
  const confPath = resolve(cwd, ".aider.conf.yml");
  let conf: string;
  try {
    conf = await readFile(confPath, "utf-8");
  } catch {
    conf = "";
  }
  const merged = mergeAiderRead(conf);
  let confNote = "read: CONVENTIONS.md already set";
  if (merged.manual) {
    confNote = "add `- CONVENTIONS.md` under read: in .aider.conf.yml (flow list not auto-merged)";
  } else if (merged.changed) {
    try {
      await writeFile(confPath, merged.next, "utf-8");
      confNote = "wired read: CONVENTIONS.md in .aider.conf.yml";
    } catch (err) {
      return {
        agent: "Aider",
        file: ".aider.conf.yml",
        action: "failed",
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  const blockNote =
    action === "unchanged" ? "kit block already current" : BLOCK_DETAIL[action](file);
  return {
    agent: "Aider",
    file,
    action: action === "unchanged" && !merged.changed ? "unchanged" : "updated",
    detail: `${blockNote}; ${confNote}`,
  };
}

/**
 * The READ-ONLY kit commands an agent should be allowed to run without a
 * permission prompt. Teaching the agent to "use kit" is useless if every
 * `kit …` hits the permission wall in auto/non-interactive mode and the agent
 * silently never runs it. These are all non-mutating: no `secrets`, `fix`,
 * `hooks add`, `agent-config`, `context use`, or `memory install` — those keep
 * prompting on purpose. Never a bypass mode; the deny rules live in agent-config-strict.ts.
 */
export const READONLY_KIT_PERMISSIONS: string[] = [
  "Bash(kit check:*)",
  "Bash(kit status:*)",
  "Bash(kit doctor:*)",
  "Bash(kit ci:*)",
  "Bash(kit analyze:*)",
  "Bash(kit escalate:*)",
  "Bash(kit context check:*)",
  "Bash(kit triage:*)",
  "Bash(kit memory search:*)",
  "Bash(kit memory stats:*)",
  "Bash(kit memory index:*)",
];

export interface PermissionResult {
  file: string;
  added: string[];
  alreadyPresent: number;
  action: "created" | "updated" | "unchanged" | "skipped" | "failed";
  detail?: string;
}

export const CODEX_KIT_PROFILE_NAME = "kit";
export const CODEX_PROFILE_BLOCK_BEGIN = "# BEGIN kit (managed Codex profile)";
export const CODEX_PROFILE_BLOCK_END = "# END kit";
export const CODEX_KIT_PROFILE_BLOCK = `${CODEX_PROFILE_BLOCK_BEGIN}
# Personal Codex profile generated by kit. Use: codex --profile ${CODEX_KIT_PROFILE_NAME}
approval_policy = "on-request"
sandbox_mode = "workspace-write"
${CODEX_PROFILE_BLOCK_END}`;

export interface CodexProfileResult {
  file: string;
  profile: string;
  action: "created" | "updated" | "unchanged" | "skipped" | "failed";
  detail?: string;
}

export function codexHomeDir(): string {
  return process.env.KIT_CODEX_DIR ?? process.env.CODEX_HOME ?? join(homedir(), ".codex");
}

export function codexKitProfilePath(): string {
  return join(codexHomeDir(), `${CODEX_KIT_PROFILE_NAME}.config.toml`);
}

function upsertCodexKitProfileBlock(existing: string): {
  next: string;
  action: "created" | "updated" | "unchanged" | "skipped";
  detail?: string;
} {
  const begin = existing.indexOf(CODEX_PROFILE_BLOCK_BEGIN);
  const end = existing.indexOf(CODEX_PROFILE_BLOCK_END);
  if (begin !== -1 && end !== -1 && end > begin) {
    const before = existing.slice(0, begin);
    const after = existing.slice(end + CODEX_PROFILE_BLOCK_END.length);
    const next = before + CODEX_KIT_PROFILE_BLOCK + after;
    return { next, action: next === existing ? "unchanged" : "updated" };
  }

  // This is a personal profile file. If the operator already declared either
  // setting outside kit's managed block, do not silently change their risk mode.
  if (/^\s*(approval_policy|sandbox_mode)\s*=/m.test(existing)) {
    return {
      next: existing,
      action: "skipped",
      detail: "existing profile owns approval_policy/sandbox_mode; not overwriting",
    };
  }

  const sep =
    existing.length === 0
      ? ""
      : existing.endsWith("\n\n")
        ? ""
        : existing.endsWith("\n")
          ? "\n"
          : "\n\n";
  return {
    next: `${existing}${sep}${CODEX_KIT_PROFILE_BLOCK}\n`,
    action: existing.length === 0 ? "created" : "updated",
  };
}

/**
 * Codex's command allowlist is `prefix_rule(..., decision="allow")` in its rules
 * files, which kit does not write. The low-friction Codex-native surface kit uses
 * is a personal profile selected explicitly by
 * `codex --profile kit`: workspace-write sandbox, on-request approvals.
 *
 * This writes under CODEX_HOME / ~/.codex, never into repo config, because
 * approval risk tolerance is a personal machine setting.
 */
export async function installCodexKitProfile(
  path: string = codexKitProfilePath(),
): Promise<CodexProfileResult> {
  const file = path;
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    return {
      file,
      profile: CODEX_KIT_PROFILE_NAME,
      action: "skipped",
      detail: "read-only mode",
    };
  }

  let existing = "";
  try {
    existing = await readFile(path, "utf-8");
  } catch {
    // Missing profile is the normal first-run path.
  }

  const { next, action, detail } = upsertCodexKitProfileBlock(existing);
  if (action === "unchanged" || action === "skipped") {
    return { file, profile: CODEX_KIT_PROFILE_NAME, action, detail };
  }

  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, next, "utf-8");
    return { file, profile: CODEX_KIT_PROFILE_NAME, action };
  } catch (err) {
    return {
      file,
      profile: CODEX_KIT_PROFILE_NAME,
      action: "failed",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Grant the agent permission to run kit's read-only commands by merging
 * allow-rules into the project's `.claude/settings.json`. Idempotent and
 * non-destructive: preserves the user's other allow rules, never touches
 * `deny`, never sets a permission mode. Only wired for Claude Code (the agent
 * whose settings schema we know).
 */
export async function installKitPermissions(
  cwd: string = process.cwd(),
): Promise<PermissionResult> {
  const file = ".claude/settings.json";
  const path = resolve(cwd, file);

  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) {
    return { file, added: [], alreadyPresent: 0, action: "skipped", detail: "read-only mode" };
  }
  // Only meaningful in a Claude Code project.
  if (!existsSync(resolve(cwd, ".claude")) && !existsSync(resolve(cwd, "CLAUDE.md"))) {
    return {
      file,
      added: [],
      alreadyPresent: 0,
      action: "skipped",
      detail: "no Claude Code project detected",
    };
  }

  let settings: { permissions?: { allow?: string[] }; [k: string]: unknown } = {};
  let existed = false;
  try {
    settings = JSON.parse(await readFile(path, "utf-8")) as typeof settings;
    existed = true;
  } catch {
    settings = {}; // absent or unreadable → start fresh (preserve nothing we can't parse)
  }

  const perms = (settings.permissions ??= {});
  const allow = (perms.allow ??= []);
  const added: string[] = [];
  let alreadyPresent = 0;
  for (const rule of READONLY_KIT_PERMISSIONS) {
    if (allow.includes(rule)) {
      alreadyPresent++;
      continue;
    }
    allow.push(rule);
    added.push(rule);
  }

  if (added.length === 0) {
    return { file, added, alreadyPresent, action: "unchanged" };
  }
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    return { file, added, alreadyPresent, action: existed ? "updated" : "created" };
  } catch (err) {
    return {
      file,
      added: [],
      alreadyPresent,
      action: "failed",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * The gate command for the Claude settings file of `cwd`: the portable line when the repository
 * commits its gates (src/portable-gate.ts), the machine's own wrapper otherwise.
 */
function settingsGateInvocation(sub: string, cwd: string): string {
  return portableGatesMode(cwd) ? portableGateCommand(sub) : kitSubcommandInvocation(sub);
}

interface SettingsHookCmd {
  type?: string;
  command: string;
  onFailure?: string;
  timeout?: number;
  async?: boolean;
}

/**
 * Default timeout in seconds for kit's Claude Code PreToolUse gate hooks, matching the
 * 120-second Cursor/Grok Build timeout (#1839). Combined with `onFailure: "block"`, a hung
 * gate fails closed after 2 minutes instead of waiting for Claude Code's 600s default.
 */
const GATE_HOOK_TIMEOUT_SEC = 120;

/**
 * A gate hook entry that fails CLOSED: with `onFailure: "block"` a gate that cannot start (exit 127,
 * a crash, or a timeout) blocks the tool call instead of letting it run. Field and semantics per
 * https://code.claude.com/docs/en/hooks (Command hook fields; Claude Code v2.1.295 or later).
 */
function gateHook(command: string): SettingsHookCmd {
  return { type: "command", command, onFailure: "block", timeout: GATE_HOOK_TIMEOUT_SEC };
}
interface SettingsHookGroup {
  matcher?: string;
  hooks?: SettingsHookCmd[];
}

function syncGateHookEntry(hook: SettingsHookCmd, desired: string): boolean {
  let updated = false;
  if (hook.command !== desired) {
    hook.command = desired;
    updated = true;
  }
  if (hook.async) return updated;
  if (hook.onFailure !== "block") {
    hook.onFailure = "block";
    updated = true;
  }
  if (hook.timeout === undefined) {
    hook.timeout = GATE_HOOK_TIMEOUT_SEC;
    updated = true;
  }
  return updated;
}

function refreshSettingsGateCommand(
  groups: SettingsHookGroup[],
  sub: string,
  desired: string,
  widen?: (groups: SettingsHookGroup[]) => boolean, // also repair a stale matcher
): { found: boolean; updated: boolean } {
  let found = false;
  let updated = false;
  for (const group of groups) {
    for (const hook of group.hooks ?? []) {
      if (typeof hook.command !== "string" || !commandIncludesSubcommand(hook.command, sub)) {
        continue;
      }
      found = true;
      if (syncGateHookEntry(hook, desired)) updated = true;
    }
  }
  if (found && widen?.(groups)) updated = true;
  return { found, updated };
}

export function replaceTomlGateCommand(content: string, sub: string, desired: string): string {
  const escapedSub = sub.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const commandLine = new RegExp(
    `^([ \\t]*command[ \\t]*=[ \\t]*)(["'])([^\\n]*\\b${escapedSub}\\b[^\\n]*)\\2([ \\t]*)$`,
    "gm",
  );
  return content.replace(
    commandLine,
    (line, lead: string, _q: string, cmd: string, tail: string) =>
      ["gate-bash", "gate-egress", "gate-mcp"].includes(sub) && !isKitGateCommand(cmd, sub)
        ? line
        : `${lead}'${desired}'${tail}`,
  );
}

function codexGateCommands(cwd: string): string[] {
  let content: string;
  try {
    content = readFileSync(resolve(cwd, ".codex/config.toml"), "utf-8");
  } catch {
    return [];
  }
  const commands: string[] = [];
  const commandLine = /^[ \t]*command[ \t]*=[ \t]*(["'])(.*?)\1/gm;
  for (const match of content.matchAll(commandLine)) {
    const command = match[2];
    if (GATE_SUBCOMMANDS.some((sub) => commandIncludesSubcommand(command, sub))) {
      commands.push(command);
    }
  }
  return commands;
}

/**
 * Gate liveness — is the deterministic ENFORCEMENT floor actually wired, or has it
 * silently vanished? A gate is only real if it's on the agent's action path; a
 * machine where kit installed the PreToolUse gates but they were later removed looks
 * green while the agent runs un-gated — the worst false green (the "floor that isn't
 * there"). This makes the floor prove it exists. Deterministic, read-only.
 *
 * The "expected" signal is a MACHINE-LOCAL marker written when a gate is installed —
 * NOT the committed CLAUDE.md block. The block travels with the repo (present in any
 * fresh checkout / CI), but the gates live in the gitignored, machine-local
 * `.claude/settings.json`; keying off the block would false-fail every clone that
 * commits its block and gitignores `.claude/` (the normal setup). The marker lives
 * beside the gates (also gitignored), so a fresh checkout has neither → correctly
 * "not installed here", while a set-up machine that lost a gate → degradation.
 */
export interface GateLiveness {
  /** Gates were installed on THIS machine for this project (marker present). */
  everInstalled: boolean;
  /** PreToolUse install-gate (`gate-bash`) present in .claude/settings.json. */
  installGate: boolean;
  /** PreToolUse env-write-gate (`gate-env`) present. */
  envGate: boolean;
  /** PreToolUse exec-broker egress gate (`gate-egress`) present. */
  egressGate: boolean;
  /** Hook rows exist but cannot reliably spawn; these produce harness-level code 127 noise. */
  problems: string[];
  problemSources?: FindingSource[];
  /** A user setting established installation in the absence of the project marker. */
  everInstalledViaUser?: true;
}

/** Machine-local marker recording that kit installed the gates here (gitignored, beside them). */
export function gateMarkerPath(cwd: string = process.cwd()): string {
  return resolve(cwd, ".claude/.kit-gates-installed");
}

/** Record that the enforcement gates were installed here (best-effort; never throws). */
export function markGatesInstalled(cwd: string = process.cwd()): void {
  try {
    const dir = resolve(cwd, ".claude");
    if (!existsSync(dir)) return; // no .claude/ → not a Claude Code project; nothing to mark
    writeFileSync(gateMarkerPath(cwd), new Date().toISOString() + "\n");
  } catch {
    /* marking is advisory — a failed touch must never break gate installation */
  }
}

export function gateLiveness(
  cwd: string = process.cwd(),
  settingsPath: string = resolve(cwd, ".claude/settings.json"),
  opts?: { allowMissingHomeWrapper?: boolean },
): GateLiveness {
  const everInstalled = existsSync(gateMarkerPath(cwd));
  const claude = preToolUseGateObservations(settingsPath, cwd);
  const codex = codexGateCommands(cwd).map((command) => ({ command, file: ".codex/config.toml" }));
  const has = (sub: string) =>
    claude.some(({ command }) => commandIncludesSubcommand(command, sub));
  return {
    everInstalled,
    installGate: has("gate-bash"),
    envGate: has("gate-env"),
    egressGate: has("gate-egress"),
    ...gateCommandProblemReport([...claude, ...codex], opts),
  };
}

/**
 * The install gate is already wired: add its group for the MCP tools that start or steer another
 * agent (gate-bash refuses them too) and gate-mcp's when missing, and write the file on any change.
 */
async function rewriteWiredInstallGate(
  file: string,
  path: string,
  settings: { hooks?: Record<string, SettingsHookGroup[]> },
  desired: string,
  change: { refreshed: boolean; skill: SkillShellWiring },
): Promise<HookInstallResult> {
  const { refreshed, skill } = change;
  const mcp = addMcpGateGroups(settings.hooks?.PreToolUse ?? [], gateHook(desired));
  if (!refreshed && !mcp && !skill.changed)
    return { file, action: "unchanged", detail: skill.note ?? "install-gate already wired" };
  const detail = mcp
    ? "gate-mcp runs for every MCP tool, install-gate for MCP tools that start or steer an agent"
    : skill.changed && !refreshed
      ? "install-gate now also runs for a skill's injected shell commands (PreSkillShellCommand)"
      : "install-gate hook command refreshed";
  try {
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    return { file, action: "updated", detail };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * A Claude Code settings file named outright: the user-level file `kit agent-config --user` writes,
 * which is `$CLAUDE_CONFIG_DIR/settings.json` when that variable is set (src/agent-config-user.ts).
 * `file` is what the result names, `path` the absolute file.
 */
export interface ClaudeSettingsTarget {
  file: string;
  path: string;
}

/**
 * Where a Claude gate installer writes, or why it skips: the given target, else the gate settings
 * file of the project at `cwd`, which must look like a Claude Code project.
 */
async function claudeGateTarget(
  cwd: string,
  target: ClaudeSettingsTarget | undefined,
): Promise<{ file: string; path: string; skip?: string }> {
  const file = target?.file ?? (await gateSettingsFile(cwd));
  const path = target?.path ?? resolve(cwd, file);
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) return { file, path, skip: "read-only mode" };
  if (!target && !existsSync(resolve(cwd, ".claude")) && !existsSync(resolve(cwd, "CLAUDE.md"))) {
    return { file, path, skip: "no Claude Code project detected" };
  }
  return { file, path };
}

/**
 * Install the PreToolUse install-gate hook into `.claude/settings.json` so an
 * un-triaged package install is BLOCKED before it runs — the *enforce* layer for
 * agent auto-mode (the rules-file block only *advises*; an agent can otherwise run
 * `npm install evil` directly and its postinstall fires before any commit). Opt-in
 * and idempotent (keyed on a hook command ending in `gate-bash`); preserves any
 * other hooks. Only wired for Claude Code today (the settings schema we know). Matcher and its
 * repair of an older `Bash`-only entry: src/gate-bash-matcher.ts.
 */
export async function installInstallGate(
  cwd: string = process.cwd(),
  target?: ClaudeSettingsTarget,
): Promise<HookInstallResult> {
  const { file, path, skip } = await claudeGateTarget(cwd, target);
  if (skip) return { file, action: "skipped", detail: skip };

  let settings: { hooks?: Record<string, SettingsHookGroup[]>; [k: string]: unknown } = {};
  let existed = false;
  try {
    settings = JSON.parse(await readFile(path, "utf-8")) as typeof settings;
    existed = true;
  } catch {
    settings = {};
  }

  const hooks = (settings.hooks ??= {});
  const pre = (hooks.PreToolUse ??= []);
  const desired = settingsGateInvocation("gate-bash", cwd);
  const existing = refreshSettingsGateCommand(pre, "gate-bash", desired, widenGateBashMatchers);
  // A skill's injected shell commands fire PreSkillShellCommand, not PreToolUse (src/skill-shell-gate.ts).
  const skill = wireSkillShellGate(hooks, gateHook(desired), claudeCodeVersion());
  if (existing.found) {
    markGatesInstalled(cwd); // gate present → record it for liveness (idempotent)
    return rewriteWiredInstallGate(file, path, settings, desired, {
      refreshed: existing.updated,
      skill,
    });
  }

  pre.push({ matcher: GATE_BASH_MATCHER, hooks: [gateHook(desired)] });
  addMcpGateGroups(pre, gateHook(desired));
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    markGatesInstalled(cwd);
    return {
      file,
      action: existed ? "updated" : "created",
      ...(skill.note ? { detail: skill.note } : {}),
    };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Install the PreToolUse env-write-gate into `.claude/settings.json`: block a
 * Write/Edit that puts a plaintext secret into a real `.env*` file BEFORE it lands
 * (`kit gate-env`) — the *enforce* layer for the "never write secrets to .env*"
 * rule, which as prose only advises. Idempotent (keyed on a command ending in
 * `gate-env`); preserves other hooks. Claude Code only (the Write/Edit tool shapes
 * we know); other agents keep the after-the-fact plaintext scan in `kit check`.
 */
export async function installEnvWriteGate(
  cwd: string = process.cwd(),
  target?: ClaudeSettingsTarget,
): Promise<HookInstallResult> {
  const { file, path, skip } = await claudeGateTarget(cwd, target);
  if (skip) return { file, action: "skipped", detail: skip };

  let settings: { hooks?: Record<string, SettingsHookGroup[]>; [k: string]: unknown } = {};
  let existed = false;
  try {
    settings = JSON.parse(await readFile(path, "utf-8")) as typeof settings;
    existed = true;
  } catch {
    settings = {};
  }

  const hooks = (settings.hooks ??= {});
  const pre = (hooks.PreToolUse ??= []);
  const desired = settingsGateInvocation("gate-env", cwd);
  const existing = refreshSettingsGateCommand(pre, "gate-env", desired);
  if (existing.found) {
    markGatesInstalled(cwd);
    if (existing.updated) {
      try {
        await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
        return { file, action: "updated", detail: "env-write-gate hook command refreshed" };
      } catch (err) {
        return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
      }
    }
    return { file, action: "unchanged", detail: "env-write-gate already wired" };
  }

  pre.push({
    matcher: "Write|Edit|NotebookEdit",
    hooks: [gateHook(desired)],
  });
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    markGatesInstalled(cwd);
    return { file, action: existed ? "updated" : "created" };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Install the PreToolUse per-session limits gate (`kit gate-limits`). `kit agent-config` wires it on
 * the tools that start an agent, for the hourly cap every project has (src/session-limits.ts);
 * `--limits-gate` wires it on every tool (`all`), which the other limits need, and so does a project
 * whose `.kit.toml` sets one of them: a limit a person wrote is held, not ignored. Widens an entry
 * that is there. Idempotent; preserves other hooks. Claude Code only.
 */
export async function installLimitsGate(
  cwd: string = process.cwd(),
  opts: { all?: boolean } = {},
): Promise<HookInstallResult> {
  const { configuredSessionLimits } = await import("./agent-start-rate.js");
  const { needsEveryTool } = await import("./session-limits.js");
  const all = opts.all ?? needsEveryTool(await configuredSessionLimits(cwd));
  const matcher = all ? "*" : AGENT_TOOLS_MATCHER;
  return installOneSettingsGate(cwd, "gate-limits", matcher, "limits gate", {
    widen: all ? widenLimitsMatcher : undefined,
  });
}

const AGENT_TOOLS_MATCHER = "Task|Agent|Workflow";

/** Point a gate-limits entry kit wrote for the agent tools at every tool. */
function widenLimitsMatcher(groups: SettingsHookGroup[]): boolean {
  let widened = false;
  for (const group of groups) {
    const own = (group.hooks ?? []).some(
      (h) => typeof h.command === "string" && commandIncludesSubcommand(h.command, "gate-limits"),
    );
    if (!own || group.matcher !== AGENT_TOOLS_MATCHER) continue;
    group.matcher = "*";
    widened = true;
  }
  return widened;
}

/**
 * `kit gate-egress` alone, on `GATE_EGRESS_MATCHER`, failing closed: `kit agent-config --user
 * --broker-gate` writes it into ~/.claude/settings.json (src/agent-config-user.ts), with no gate-fs.
 * An existing entry is refreshed and a stale matcher widened, as `installBrokerGates` does.
 */
export async function installEgressGate(
  cwd: string = process.cwd(),
  target?: ClaudeSettingsTarget,
): Promise<HookInstallResult> {
  return installOneSettingsGate(cwd, "gate-egress", GATE_EGRESS_MATCHER, "egress gate", {
    widen: widenGateEgressMatchers,
    target,
  });
}

/** One PreToolUse gate entry in the Claude settings file of `cwd`, added or refreshed. */
async function installOneSettingsGate(
  cwd: string,
  sub: string,
  matcher: string,
  label: string,
  opts: {
    /** Also repair a stale matcher. */
    widen?: (groups: SettingsHookGroup[]) => boolean;
    target?: ClaudeSettingsTarget;
  } = {},
): Promise<HookInstallResult> {
  const { widen, target } = opts;
  const { file, path, skip } = await claudeGateTarget(cwd, target);
  if (skip) return { file, action: "skipped", detail: skip };
  let settings: { hooks?: Record<string, SettingsHookGroup[]>; [k: string]: unknown } = {};
  let existed = false;
  try {
    settings = JSON.parse(await readFile(path, "utf-8")) as typeof settings;
    existed = true;
  } catch {
    settings = {};
  }
  const pre = ((settings.hooks ??= {}).PreToolUse ??= []);
  const desired = settingsGateInvocation(sub, cwd);
  const existing = refreshSettingsGateCommand(pre, sub, desired, widen);
  if (existing.found && !existing.updated) {
    return { file, action: "unchanged", detail: `${label} already wired` };
  }
  if (!existing.found) pre.push({ matcher, hooks: [gateHook(desired)] });
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    return { file, action: existed ? "updated" : "created" };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Install the exec-broker PreToolUse gates (Pillar 3) into `.claude/settings.json`:
 * `kit gate-egress` (matcher `Bash|PowerShell|WebFetch`) blocks network targets outside the signed
 * [scope].egress, the host of a WebFetch `url` among them (src/broker/fetch-tool.ts names the
 * fetch tools it does not read),
 * and `kit gate-fs` (matcher `Write|Edit|NotebookEdit`) blocks writes outside [scope].fs.
 *
 * Unlike the install/env gates this is OPT-IN (`kit agent-config --broker-gate`), NOT default:
 * the broker is fail-closed, so a wired egress-gate with no verified scope denies every network
 * target it can read in a command (src/broker/extract.ts lists which; a tool it cannot read
 * passes, so this is not a network boundary) — desirable only once the operator has declared +
 * signed a `[scope]`/RoE. Wiring it is that
 * deliberate opt-in. Claude Code here; Codex gets gate-egress from installBrokerGatesCodex
 * (src/agent-config-codex-egress.ts); `installEgressGate` writes gate-egress alone, for the user-level
 * file. Idempotent (keyed on each gate command); preserves other hooks.
 */
export async function installBrokerGates(cwd: string = process.cwd()): Promise<HookInstallResult> {
  const file = await gateSettingsFile(cwd);
  const path = resolve(cwd, file);

  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) return { file, action: "skipped", detail: "read-only mode" };
  if (!existsSync(resolve(cwd, ".claude")) && !existsSync(resolve(cwd, "CLAUDE.md"))) {
    return { file, action: "skipped", detail: "no Claude Code project detected" };
  }

  let settings: { hooks?: Record<string, SettingsHookGroup[]>; [k: string]: unknown } = {};
  let existed = false;
  try {
    settings = JSON.parse(await readFile(path, "utf-8")) as typeof settings;
    existed = true;
  } catch {
    settings = {};
  }

  const hooks = (settings.hooks ??= {});
  const pre = (hooks.PreToolUse ??= []);
  const desiredEgress = settingsGateInvocation("gate-egress", cwd);
  const desiredFs = settingsGateInvocation("gate-fs", cwd);
  const egress = refreshSettingsGateCommand(
    pre,
    "gate-egress",
    desiredEgress,
    widenGateEgressMatchers,
  );
  const fs = refreshSettingsGateCommand(pre, "gate-fs", desiredFs);
  if (egress.found && fs.found) {
    if (egress.updated || fs.updated) {
      try {
        await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
        return { file, action: "updated", detail: "broker gate hook command refreshed" };
      } catch (err) {
        return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
      }
    }
    return { file, action: "unchanged", detail: "broker gates already wired" };
  }
  if (!egress.found) pre.push({ matcher: GATE_EGRESS_MATCHER, hooks: [gateHook(desiredEgress)] });
  if (!fs.found) {
    pre.push({
      matcher: "Write|Edit|NotebookEdit",
      hooks: [gateHook(desiredFs)],
    });
  }
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    return { file, action: existed ? "updated" : "created" };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Codex install-gate: a `[[hooks.PreToolUse]]` block in `.codex/config.toml`
 * (matcher `^Bash$`) that runs `kit gate-bash` and exits 2 to block. We APPEND
 * the TOML block as text rather than parse→stringify, so the user's existing
 * config + comments are preserved; idempotent via a `gate-bash` text check.
 *
 * Writing the hook does not make Codex run it: Codex runs a project hook only in a trusted project
 * and only after the user trusts that hook (src/codex-hook-trust.ts cites the code). The result's
 * `next` names those steps until both hold. kit never writes the trust: that is the user's decision.
 * Once wired, it marks `.codex/.kit-gate-installed`, so `kit check` fails if the gate is later removed.
 *
 * The matcher stays `^Bash$`. Codex's `apply_patch` also fires PreToolUse, but sends the raw patch
 * text in `tool_input.command` (codex-rs/core/src/tools/handlers/apply_patch.rs:370-375), which
 * gate-bash would read as a shell command. A file-write gate for it is separate work.
 */
export async function installInstallGateCodex(
  cwd: string = process.cwd(),
): Promise<HookInstallResult> {
  const { addCodexMcpGate } = await import("./agent-config-mcp-gate.js");
  const result = await addCodexMcpGate(cwd, await writeInstallGateCodex(cwd));
  if (result.action === "skipped" || result.action === "failed") return result;
  const { codexGateStatus, codexActivationSteps, markCodexGateInstalled } =
    await import("./codex-hook-trust.js");
  markCodexGateInstalled(cwd); // the gate is wired: `codex install-gate liveness` keys off this
  const status = codexGateStatus(cwd, homedir(), process.env);
  const next = status ? codexActivationSteps(resolve(cwd), status) : [];
  return next.length > 0 ? { ...result, next } : result;
}

/**
 * kit's Codex gate is already wired: refresh its command and, when missing, append the block for the
 * MCP tools that start or steer an agent. That block is separate, so the trusted `^Bash$` hook keeps
 * its hash; Codex asks the user to trust the new one.
 */
async function rewriteWiredCodexGate(w: {
  file: string;
  path: string;
  existing: string;
  refreshed: string;
  mcp: boolean;
  desired: string;
  flag: string;
}): Promise<HookInstallResult> {
  const { file, flag } = w;
  const next = w.mcp ? w.refreshed + codexOrchestrationBlock(w.desired) : w.refreshed;
  if (next === w.existing) {
    return { file, action: "unchanged", detail: `install-gate already wired${flag}` };
  }
  const what = w.mcp
    ? "install-gate now also runs for MCP tools that start an agent"
    : "install-gate hook command refreshed";
  try {
    await writeFile(w.path, next, "utf-8");
    return { file, action: "updated", detail: `${what}${flag}` };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * kit's gate-bash as one Codex PreToolUse block for `matcher`. Single-quoted TOML literals: the
 * invocation has double quotes but no single quotes.
 */
export function codexGateTomlBlock(matcher: string, desired: string): string {
  return `\n[[hooks.PreToolUse]]\nmatcher = '${matcher}'\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '${desired}'\n`;
}

/** kit's gate-bash for the orchestration MCP tools, as a Codex PreToolUse block (TOML literals). */
function codexOrchestrationBlock(desired: string): string {
  return codexGateTomlBlock(ORCHESTRATION_MCP_MATCHER, desired);
}

async function writeInstallGateCodex(cwd: string): Promise<HookInstallResult> {
  const file = ".codex/config.toml";
  const path = resolve(cwd, file);
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) return { file, action: "skipped", detail: "read-only mode" };
  if (!existsSync(resolve(cwd, ".codex")) && !existsSync(resolve(cwd, "AGENTS.md"))) {
    return { file, action: "skipped", detail: "no Codex project detected" };
  }

  let existing: string;
  let existed = false;
  try {
    existing = await readFile(path, "utf-8");
    existed = true;
  } catch {
    existing = "";
  }
  const desired = kitGateInvocation();
  const { codexGateHooks, codexLookalikeCount } = await import("./codex-hook-trust.js");
  const lookalikes = codexLookalikeCount(existing);
  const flag =
    lookalikes > 0
      ? `; left ${lookalikes} gate-bash look-alike hook(s) untouched: not kit's, do not trust them`
      : "";
  const refreshed = replaceTomlGateCommand(existing, "gate-bash", desired);
  const kitHooks = codexGateHooks(refreshed);
  if (kitHooks.length > 0) {
    const mcp = !kitHooks.some((h) => h.matcher === ORCHESTRATION_MCP_MATCHER);
    return rewriteWiredCodexGate({ file, path, existing, refreshed, mcp, desired, flag });
  }
  // Single-quoted TOML literal — the invocation has double quotes, but no single quotes.
  const block = `\n[[hooks.PreToolUse]]\nmatcher = "^Bash$"\n[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = '${desired}'\n`;
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, existing + block + codexOrchestrationBlock(desired), "utf-8");
    return {
      file,
      action: existed ? "updated" : "created",
      ...(flag ? { detail: flag.slice(2) } : {}),
    };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/** The gate command as an argv array (`[node, cli.js, "gate-bash"]`) for execFileSync.
 *  On POSIX the self-healing wrapper is a shebanged, executable sh script that
 *  execFileSync can spawn directly, so prefer it for the same node-version-switch
 *  resilience as `kitGateInvocation`. On win32 the POSIX wrapper is not runnable via
 *  execFileSync (no shebang honoring), so keep the absolute node+cli form there. */
export function kitGateArgv(): string[] {
  if (process.platform !== "win32") {
    const wrapper = kitWrapperPath();
    if (existsSync(wrapper)) return [wrapper, "gate-bash"];
  }
  const entry = process.argv[1];
  if (entry) return [process.execPath, resolve(entry), "gate-bash"];
  return ["kit", "gate-bash"]; // last resort — relies on PATH
}

/**
 * Augment (Auggie) install-gate: a `PreToolUse` hook in `.augment/settings.json`
 * (same nested hooks > Event > matcher > hooks[] shape as Claude Code). The one
 * adaptation is the shell-tool matcher is `"launch-process"` (Augment's process
 * tool). Augment passes the command at `tool_input.command` and blocks on exit 2,
 * so `kit gate-bash` works unchanged. We write the committable project file
 * (config precedence: system > project `.augment/settings.json` > `.local` > user).
 * Idempotent; preserves other settings/hooks.
 */
export async function installInstallGateAugment(
  cwd: string = process.cwd(),
): Promise<HookInstallResult> {
  const file = ".augment/settings.json";
  const path = resolve(cwd, file);
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (isReadOnlyMode()) return { file, action: "skipped", detail: "read-only mode" };
  if (!existsSync(resolve(cwd, ".augment")) && !existsSync(resolve(cwd, ".augment-guidelines"))) {
    return { file, action: "skipped", detail: "no Augment project detected" };
  }
  let settings: { hooks?: Record<string, SettingsHookGroup[]>; [k: string]: unknown } = {};
  let existed = false;
  try {
    settings = JSON.parse(await readFile(path, "utf-8")) as typeof settings;
    existed = true;
  } catch {
    settings = {};
  }
  const hooks = (settings.hooks ??= {});
  const pre = (hooks.PreToolUse ??= []);
  if (pre.some((g) => g.hooks?.some((h) => h.command?.endsWith("gate-bash")))) {
    return { file, action: "unchanged", detail: "install-gate already wired" };
  }
  pre.push({
    // Auggie 1.x renamed launch-process to bash; the old name "still match[es] … for now".
    matcher: "bash|launch-process",
    hooks: [{ type: "command", command: kitGateInvocation() }],
  });
  try {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(settings, null, 2) + "\n", "utf-8");
    return { file, action: existed ? "updated" : "created" };
  } catch (err) {
    return { file, action: "failed", detail: err instanceof Error ? err.message : String(err) };
  }
}

/** Per-agent install-gate result. */
export interface GateInstallEntry {
  agent:
    | "Claude Code"
    | "Claude Code (env-write)"
    | "Claude Code (agent cap)"
    | "Codex"
    | "Amazon Q"
    | "Kiro"
    | "Factory Droid"
    | "Augment"
    | "Antigravity"
    | "Gemini CLI"
    | "Cursor"
    | "OpenCode"
    | "Cline"
    | "Copilot CLI"
    | "Git post-checkout (new worktrees)";
  result: HookInstallResult;
}

/**
 * The post-checkout hook that gates a new worktree (see worktree-gates.ts). A worktree starts without
 * the per-checkout gates, so git is told to install them when it creates one. Idempotent, and a hook
 * kit did not write is left alone.
 */
export async function installWorktreeGateHook(
  cwd: string = process.cwd(),
): Promise<HookInstallResult> {
  const file = ".git/hooks/post-checkout";
  const { installOneHook } = await import("./hooks-single.js");
  const r = await installOneHook("post-checkout", ["kit worktree-gates"], ".git", cwd);
  const action = r.action === "installed" ? "created" : r.action;
  return { file, action, detail: r.detail };
}

/** Wire the PreToolUse install-gate for every supported agent present in the project. */
export async function installAllInstallGates(
  cwd: string = process.cwd(),
  opts: { worktreeHook?: boolean } = {},
): Promise<GateInstallEntry[]> {
  // Write/refresh the self-healing wrapper FIRST so every gate hook below embeds a
  // wrapper invocation (which survives a node-version switch) instead of a baked
  // node path. Best-effort and skipped in read-only mode; if the wrapper can't be
  // written, kitGateInvocation()/kitGateArgv() transparently fall back to the
  // absolute node+cli form.
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (!isReadOnlyMode()) ensureKitWrapper();
  const entries: GateInstallEntry[] = [
    { agent: "Claude Code", result: await installInstallGate(cwd) },
    { agent: "Codex", result: await installInstallGateCodex(cwd) },
    { agent: "Amazon Q", result: await installInstallGateAmazonQ(cwd) },
    { agent: "Kiro", result: await installInstallGateKiro(cwd) },
    { agent: "Factory Droid", result: await installInstallGateDroid(cwd) },
    { agent: "Augment", result: await installInstallGateAugment(cwd) },
    { agent: "Antigravity", result: await installInstallGateAntigravity(cwd) },
    { agent: "Gemini CLI", result: await installInstallGateGemini(cwd) },
    { agent: "Cursor", result: await installInstallGateCursor(cwd) },
    { agent: "OpenCode", result: await installInstallGateOpenCode(cwd) },
    { agent: "Cline", result: await installInstallGateCline(cwd) },
    { agent: "Copilot CLI", result: await installInstallGateCopilot(cwd) },
    // Env-write-gate (block plaintext secrets aimed at .env* BEFORE they land) —
    // Claude Code only today; other agents keep the after-the-fact plaintext scan.
    { agent: "Claude Code (env-write)", result: await installEnvWriteGate(cwd) },
    { agent: "Claude Code (agent cap)", result: await installLimitsGate(cwd) },
  ];
  // Git post-checkout: a new worktree starts without the per-checkout gates above. The hook belongs
  // to the shared repository, so installing the gates in a worktree (worktreeHook: false) leaves it.
  if (opts.worktreeHook !== false) {
    const result = await installWorktreeGateHook(cwd);
    entries.push({ agent: "Git post-checkout (new worktrees)", result });
  }
  return entries;
}
