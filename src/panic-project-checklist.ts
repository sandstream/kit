// The project half of the `kit panic` checklist: the secret names this project declares and the
// accounts behind the agent harnesses configured in it (kit-research
// `artex-divd-incident-and-advisories-vs-kit`, plan item 2).
//
// Names only, never values: the manifest is read through kit's own readers (`loadConfig` +
// `buildInventory` for `.kit.toml` `[secrets.keys]`, `parseEnvTemplateKeys` for `.env.example`)
// and harnesses through `detectAgentTargets`. Fail closed: a manifest kit cannot read is printed
// as a warning line, never as silence, so a person does not take "no names" for "nothing to rotate".
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "./config.js";
import { buildInventory } from "./secrets-inventory.js";
import { parseEnvTemplateKeys } from "./toml-generator.js";
import { detectAgentTargets } from "./agent-config.js";

/** The env templates `kit init` seeds `[secrets.keys]` from, in its order. */
const ENV_TEMPLATES = [".env.example", ".env.template", ".env.sample"];

/** The account behind each harness `detectAgentTargets` can report. */
const HARNESS_ACCOUNTS: Record<string, { account: string; action: string; url: string }> = {
  "Claude Code": {
    account: "Anthropic",
    action: "log out all devices, rotate API keys",
    url: "https://console.anthropic.com/settings/keys",
  },
  Codex: {
    account: "OpenAI (Codex; AGENTS.md is also read by OpenCode, Kiro, Factory and Kilo)",
    action: "log out ChatGPT sessions, revoke API keys",
    url: "https://platform.openai.com/api-keys",
  },
  "Gemini CLI": {
    account: "Google",
    action: "revoke Gemini CLI's OAuth access, delete AI Studio API keys",
    url: "https://myaccount.google.com/permissions",
  },
  Cursor: { account: "Cursor", action: "log out sessions, rotate API keys", url: "" },
  Cline: { account: "the model providers whose keys Cline stores", action: "rotate them", url: "" },
  Copilot: { account: "GitHub (Copilot)", action: "covered by the GitHub item above", url: "" },
  Augment: { account: "Augment Code", action: "log out sessions", url: "" },
};

export interface ChecklistLine {
  text: string;
  /** A warning: kit could not read something, so the list above it is incomplete. */
  warn?: boolean;
}

function templateKeys(
  root: string,
): { file: string; keys: string[] } | { file: string; error: true } | null {
  for (const file of ENV_TEMPLATES) {
    const p = join(root, file);
    if (!existsSync(p)) continue;
    try {
      return { file, keys: parseEnvTemplateKeys(readFileSync(p, "utf-8")) };
    } catch {
      return { file, error: true };
    }
  }
  return null;
}

async function manifestLines(root: string, declared: Set<string>): Promise<ChecklistLine[]> {
  const path = join(root, ".kit.toml");
  if (!existsSync(path)) return [];
  let entries;
  try {
    entries = buildInventory(await loadConfig(path));
  } catch (err) {
    // The parser's message can quote a line of the file, and an inline value with it: name the
    // error kind only.
    const kind = err instanceof Error ? err.name : "error";
    return [
      {
        text: `could not read .kit.toml (${kind}): its secret names are NOT listed; run kit check`,
        warn: true,
      },
    ];
  }
  const byBackend = new Map<string, string[]>();
  for (const e of entries) {
    declared.add(e.name);
    byBackend.set(e.source, [...(byBackend.get(e.source) ?? []), e.name]);
  }
  return [...byBackend].map(([backend, names]) => ({
    text: `[ ] ${backend}: ${names.join(", ")}  (plan: kit secrets incident ${backend})`,
  }));
}

/** The secret names this project declares, grouped by backend. Never empty: no manifest says so. */
export async function projectSecretLines(root: string): Promise<ChecklistLine[]> {
  const declared = new Set<string>();
  const lines = await manifestLines(root, declared);
  const tpl = templateKeys(root);
  if (tpl && "error" in tpl) {
    lines.push({ text: `could not read ${tpl.file}: its names are NOT listed`, warn: true });
  } else if (tpl) {
    const extra = tpl.keys.filter((k) => !declared.has(k));
    if (extra.length) {
      lines.push({ text: `[ ] ${tpl.file} only: ${extra.join(", ")}  (rotate at each provider)` });
    }
  }
  if (lines.length === 0) {
    const where = existsSync(join(root, ".kit.toml"))
      ? "no [secrets.keys] in .kit.toml"
      : "no .kit.toml";
    lines.push({
      text: `${where} and no ${ENV_TEMPLATES.join("/")}: kit cannot list this project's secrets; check them by hand`,
      warn: true,
    });
  }
  return lines;
}

/** The accounts behind the harnesses kit detects in this project (rules files and marker dirs). */
export function harnessAccountLines(root: string): ChecklistLine[] {
  let agents: string[];
  try {
    agents = detectAgentTargets(root).map((t) => t.agent);
  } catch {
    return [
      {
        text: "could not detect the agent harnesses in this repo; check every one you use",
        warn: true,
      },
    ];
  }
  return agents.map((agent) => {
    const a = HARNESS_ACCOUNTS[agent];
    if (!a) return { text: `[ ] ${agent}: its provider account`, warn: false };
    return { text: `[ ] ${agent} → ${a.account}: ${a.action}${a.url ? `  ${a.url}` : ""}` };
  });
}

/** What the harness lines cannot see, printed under them. */
export const HARNESS_SCOPE_NOTE =
  "detected from this repo's rules files and marker dirs (none found: kit assumes Claude Code + Codex). " +
  "Not seen: harnesses set up only in your home directory, and Windsurf, Aider, Amazon Q, Antigravity, Continue.";
