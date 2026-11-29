/**
 * Gates wired at user level. `kit agent-config --user` writes `gate-bash` and `gate-env` into
 * `~/.claude/settings.json`, which Claude Code applies in every project on the machine. The
 * liveness row reads only the project's `.claude/settings*.json`, so a checkout gated from the
 * user file looked ungated. This folds the user file's gates into the project view.
 *
 * Only `settings.json` is read: Claude Code has no user-level `settings.local.json`.
 * The home directory comes from `os.homedir()` (HOME on POSIX, USERPROFILE on Windows).
 */
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { settingsGateObservations } from "./gate-settings.js";
import {
  commandIncludesSubcommand,
  gateCommandProblemReport,
} from "./agent-config-hook-liveness.js";
import type { GateLiveness } from "./agent-config.js";

/** The user-level Claude Code settings file. */
export function userSettingsPath(home: string = homedir()): string {
  return join(home, ".claude", "settings.json");
}

/** The settings for the active Claude configuration directory. */
export function activeClaudeGateSettings() {
  const dir = process.env.CLAUDE_CONFIG_DIR?.trim();
  return dir
    ? { path: resolve(dir, "settings.json"), file: "$CLAUDE_CONFIG_DIR/settings.json" }
    : { path: userSettingsPath(), file: "~/.claude/settings.json" };
}

/** kit gate commands in the user-level PreToolUse hooks. */
export function userGateCommands(home: string = homedir()): string[] {
  return settingsGateObservations(userSettingsPath(home)).map(({ command }) => command);
}

/**
 * The project's gate liveness with the user-level gates added. A kit gate in the user file means
 * kit gated this machine, so it counts as installed; a user file with one gate and not the other
 * is a hole, as it is in a project file. A user gate that cannot start is a problem here too.
 */
export function withUserGates(live: GateLiveness, home?: string): GateLiveness {
  const { path, file } =
    home === undefined
      ? activeClaudeGateSettings()
      : { path: userSettingsPath(home), file: "~/.claude/settings.json" };
  const commands = settingsGateObservations(path, file);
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
