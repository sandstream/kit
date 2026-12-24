// Codex's sandbox, for commands that run code from a pull request branch.
//
// The flags are those of `codex sandbox` in Codex 0.179.0: its command reference
// (https://developers.openai.com/codex/cli/reference, read 2026-12-22) and `cli/src/debug_sandbox.rs`
// at tag rust-v0.179.0. `sandbox_mode` is set here because `codex sandbox` is read-only without it.
// A Codex that does not take a flag, or takes it and does less, fails the probe: no repair starts.
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** The settings that hold for Codex itself and for the checks, over the person's own config. */
export function closed(writable = []) {
  return [
    'sandbox_mode="workspace-write"',
    "sandbox_workspace_write.network_access=false",
    `sandbox_workspace_write.writable_roots=${JSON.stringify(writable)}`,
    "sandbox_workspace_write.exclude_tmpdir_env_var=true",
    "sandbox_workspace_write.exclude_slash_tmp=true",
  ].flatMap((setting) => ["-c", setting]);
}

/** What a process that reads the branch gets: paths and a language, never a token. */
export function plainEnv(tmp, env) {
  const kept = ["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "SHELL", "CODEX_HOME"];
  const out = Object.fromEntries(kept.flatMap((k) => (env[k] ? [[k, env[k]]] : [])));
  return { ...out, CI: "1", TMPDIR: tmp, npm_config_cache: join(tmp, "npm"), KIT_NO_DOWNLOAD: "1" };
}

export const sandboxed = (tmp, command) => ["codex", "sandbox", ...closed([tmp]), "--", ...command];

/** Why commands from a branch must not run here, or null when the sandbox held on every point. */
export function sandboxProblem(tree, outside, tmp, env) {
  if (process.platform === "win32") return "the checks of a Codex repair are not built for Windows";
  const probe = join(fileURLToPath(import.meta.url), "..", "probe.mjs");
  const args = [probe, tree, outside, ...sandboxed(tmp, [])];
  const result = spawnSync(process.execPath, args, {
    encoding: "utf8",
    env,
    timeout: 90_000,
  });
  let seen;
  try {
    seen = JSON.parse(result.stdout);
  } catch {
    return "the sandbox probe gave no answer";
  }
  if (seen.ran !== true) return "`codex sandbox` did not run a command with kit's flags";
  for (const [key, what] of [
    ["git", "the branch's .git"],
    ["outside", "a file outside the branch"],
    ["network", "the network"],
    ["socket", "a socket file outside the branch"],
  ]) {
    if (seen[key] !== false) return `a command in \`codex sandbox\` reached ${what}`;
  }
  return null;
}
