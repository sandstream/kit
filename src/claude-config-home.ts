/**
 * Where Claude Code keeps its user-level folder. It is `~/.claude`, unless `CLAUDE_CONFIG_DIR` is
 * set: then Claude Code reads `settings.json` (and the rest of its user folder) from that directory
 * instead, and `~/.claude` is not read at all. A launcher that gives each chat its own config home
 * (kit-research `turnstone-vs-kit`: Turnstone starts Claude Code with `CLAUDE_CONFIG_DIR=<chat>/home`
 * and an empty `settings.json`) therefore drops every gate `kit agent-config --user` wrote to
 * `~/.claude/settings.json`. Every kit reader of the user folder resolves it here, so the gate
 * liveness row, `kit posture` and `kit agent-config --user` agree with what Claude Code loads.
 *
 * Codex has the same shape with `CODEX_HOME` (`codexHome` in src/agent-audit-user.ts).
 */
import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { identityOf, sameIdentity } from "./utils/same-file.js";

export type HarnessEnv = Record<string, unknown>;

export interface ConfigHome {
  /** The directory the harness reads. */
  dir: string;
  /** How it is shown: `~/.claude` or `$CLAUDE_CONFIG_DIR`, never the home path. */
  shown: string;
  /** True when the environment variable chose it. */
  fromEnv: boolean;
}

/** The Claude Code user folder for `home` and `env`. Pure. */
export function claudeConfigHome(home: string, env: HarnessEnv): ConfigHome {
  const raw = env.CLAUDE_CONFIG_DIR;
  const set = typeof raw === "string" ? raw.trim() : "";
  return set
    ? { dir: set, shown: "$CLAUDE_CONFIG_DIR", fromEnv: true }
    : { dir: join(home, ".claude"), shown: "~/.claude", fromEnv: false };
}

/**
 * The environment to resolve a config home with. With no `home` given, the caller asks about this
 * machine, so the process environment applies. With a `home` given (a fixture, a scratch copy) and
 * no `env`, no variable applies: a test of a temp home run from a shell that sets
 * `CLAUDE_CONFIG_DIR` must not read, or write, the real config home.
 */
export function harnessEnv(home: string | undefined, env: HarnessEnv | undefined): HarnessEnv {
  return env ?? (home === undefined ? process.env : {});
}

/** The Claude Code user folder for an optional `home` and `env` (see `harnessEnv`). */
export function claudeConfigHomeFor(home?: string, env?: HarnessEnv): ConfigHome {
  return claudeConfigHome(home ?? homedir(), harnessEnv(home, env));
}

function real(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return resolve(path);
  }
}

/**
 * True when `a` and `b` are the same directory: the same file id when both exist (this holds
 * through symlinks, `/tmp` → `/private/tmp` and case-insensitive file systems), else the same
 * resolved path, compared without case on Windows and macOS.
 */
export function sameDirectory(
  a: string,
  b: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (sameIdentity(identityOf(a), identityOf(b))) return true;
  const [x, y] = [real(a), real(b)];
  const fold = platform === "win32" || platform === "darwin";
  return fold ? x.toLowerCase() === y.toLowerCase() : x === y;
}
