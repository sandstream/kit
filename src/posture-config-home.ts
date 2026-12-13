/**
 * `kit posture` when a harness reads its user config from somewhere other than the default.
 *
 * kit-research `turnstone-vs-kit`: a launcher starts Claude Code with `CLAUDE_CONFIG_DIR=<chat>/home`
 * and Codex with `CODEX_HOME=<chat>/home`, each holding an empty config. The harness then reads
 * none of `~/.claude/settings.json` or `~/.codex/config.toml`, so the gates
 * `kit agent-config --user` wrote there do not run. Posture used to list them as in force.
 *
 * Two facts come from here, and no new failure:
 * - each config home that a variable moves away from the default, and which of kit's gates are in
 *   it (`configHomes`), printed as one line per harness;
 * - each Claude Code gate that sits in `~/.claude/settings.json` but is wired nowhere the harness
 *   reads (`strandedUserGates`), listed as not in force with the reason.
 *
 * The posture JSON holds no absolute path (src/posture.ts); the directory is named only in the text
 * output, read from the same variable.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { codexHome } from "./agent-audit-user.js";
import { commandIncludesSubcommand } from "./agent-config-hook-liveness.js";
import { claudeConfigHome, sameDirectory, type HarnessEnv } from "./claude-config-home.js";
import { codexKitHooks } from "./codex-hook-trust.js";
import { userGateCommands } from "./gate-liveness-user.js";

/** A harness whose user config home is not the default one. */
export interface PostureConfigHome {
  harness: "claude-code" | "codex";
  /** The variable that moved it. */
  variable: "CLAUDE_CONFIG_DIR" | "CODEX_HOME";
  /** The home the harness would read without the variable. */
  default: "~/.claude" | "~/.codex";
  /** kit's gates in the config home in use, sorted; empty when none are there. */
  kit_gates: string[];
}

const USER_GATES = ["gate-bash", "gate-env", "gate-egress"];

function claudeGates(home: string, env: HarnessEnv): string[] {
  const commands = userGateCommands(home, env);
  return USER_GATES.filter((g) => commands.some((c) => commandIncludesSubcommand(c, g)));
}

function codexGates(dir: string): string[] {
  let text: string;
  try {
    text = readFileSync(join(dir, "config.toml"), "utf-8");
  } catch {
    return [];
  }
  try {
    return [...new Set(codexKitHooks(text).map((h) => h.gate))].sort();
  } catch {
    return []; // unparseable TOML holds no gate Codex runs
  }
}

/** The harness config homes moved away from their default, Claude Code first. */
export function configHomes(home: string, env: HarnessEnv): PostureConfigHome[] {
  const out: PostureConfigHome[] = [];
  const claude = claudeConfigHome(home, env);
  if (claude.fromEnv && !sameDirectory(claude.dir, join(home, ".claude"))) {
    const kit_gates = claudeGates(home, env);
    out.push({
      harness: "claude-code",
      variable: "CLAUDE_CONFIG_DIR",
      default: "~/.claude",
      kit_gates,
    });
  }
  const codex = codexHome(home, env);
  if (codex.shown === "$CODEX_HOME" && !sameDirectory(codex.dir, join(home, ".codex"))) {
    const kit_gates = codexGates(codex.dir);
    out.push({ harness: "codex", variable: "CODEX_HOME", default: "~/.codex", kit_gates });
  }
  return out;
}

const HARNESS_NAME: Record<PostureConfigHome["harness"], string> = {
  "claude-code": "Claude Code",
  codex: "Codex",
};

/** One line per moved config home; `env` names the directory, else the variable stands for it. */
export function configHomeLine(h: PostureConfigHome, env: HarnessEnv): string {
  const raw = env[h.variable];
  const dir = typeof raw === "string" && raw.trim() !== "" ? raw.trim() : `$${h.variable}`;
  const gates =
    h.kit_gates.length === 0
      ? "kit's user-level gates are not installed there"
      : `kit's user-level gates installed there: ${h.kit_gates.join(", ")}`;
  return `${HARNESS_NAME[h.harness]} config home is ${dir} (${h.variable}), not ${h.default}: ${gates}`;
}

/**
 * The Claude Code gates in `~/.claude/settings.json` that are not wired anywhere Claude Code reads
 * while `CLAUDE_CONFIG_DIR` points elsewhere. `wired` is the gate view posture already holds (the
 * project files and the config home in use). Empty when the variable is not set.
 */
export function strandedUserGates(
  home: string,
  env: HarnessEnv,
  wired: (gate: string) => boolean,
): string[] {
  if (!configHomes(home, env).some((h) => h.harness === "claude-code")) return [];
  const atDefault = claudeGates(home, {});
  return atDefault.filter((g) => !wired(g));
}
