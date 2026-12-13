/**
 * Gates wired at user level. `kit agent-config --user` writes `gate-bash` and `gate-env` into
 * `~/.claude/settings.json`, which Claude Code applies in every project on the machine, and
 * `gate-egress` with `--broker-gate`. The
 * liveness row reads only the project's `.claude/settings*.json`, so a checkout gated from the
 * user file looked ungated. This folds the user file's gates into the project view.
 *
 * Only `settings.json` is read: Claude Code has no user-level `settings.local.json`.
 * The home directory comes from `os.homedir()` (HOME on POSIX, USERPROFILE on Windows). The user
 * folder is `$CLAUDE_CONFIG_DIR` when that variable is set, because Claude Code then reads its
 * settings there and not from `~/.claude` (src/claude-config-home.ts): a launcher with its own
 * config home loads none of the gates in `~/.claude/settings.json`, so they do not count here.
 */
import { join } from "node:path";
import { claudeConfigHomeFor, type HarnessEnv } from "./claude-config-home.js";
import { settingsGateObservations } from "./gate-settings.js";
import {
  commandIncludesSubcommand,
  gateCommandProblemReport,
} from "./agent-config-hook-liveness.js";
import type { GateLiveness } from "./agent-config.js";

/**
 * The user-level Claude Code settings file. With no `home`, this machine's, honouring
 * `CLAUDE_CONFIG_DIR`; with a `home` and no `env`, `<home>/.claude/settings.json`.
 */
export function userSettingsPath(home?: string, env?: HarnessEnv): string {
  return join(claudeConfigHomeFor(home, env).dir, "settings.json");
}

/** The user-level settings file as shown: `~/.claude/settings.json` or `$CLAUDE_CONFIG_DIR/…`. */
export function userSettingsShown(home?: string, env?: HarnessEnv): string {
  return `${claudeConfigHomeFor(home, env).shown}/settings.json`;
}

/** kit gate commands in the user-level PreToolUse hooks. */
export function userGateCommands(home?: string, env?: HarnessEnv): string[] {
  return settingsGateObservations(userSettingsPath(home, env)).map(({ command }) => command);
}

/**
 * The project's gate liveness with the user-level gates added. A kit gate in the user file means
 * kit gated this machine, so it counts as installed; a user file with one gate and not the other
 * is a hole, as it is in a project file. A user gate that cannot start is a problem here too.
 */
export function withUserGates(live: GateLiveness, home?: string, env?: HarnessEnv): GateLiveness {
  const commands = settingsGateObservations(
    userSettingsPath(home, env),
    userSettingsShown(home, env),
  );
  if (commands.length === 0) return live;
  const has = (sub: string) =>
    commands.some(({ command }) => commandIncludesSubcommand(command, sub));
  const report = gateCommandProblemReport(commands);
  const problemSources = [...(live.problemSources ?? []), ...(report.problemSources ?? [])];
  return {
    everInstalled: true,
    ...((!live.everInstalled || live.everInstalledViaUser) && {
      everInstalledViaUser: true as const,
    }),
    installGate: live.installGate || has("gate-bash"),
    envGate: live.envGate || has("gate-env"),
    egressGate: live.egressGate || has("gate-egress"),
    problems: [...live.problems, ...report.problems],
    ...(problemSources.length > 0 && { problemSources }),
  };
}
