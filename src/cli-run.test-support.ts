/** Shared by the cli*.test.ts files: run the built CLI in a fixture directory. */
import { mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const exec = promisify(execFile);

// Resolve CLI path relative to this compiled test file
export const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/**
 * The test runner's env without the variables that mark an agent session (`agent-session.ts`).
 * Run from inside Claude Code or Codex, the CLI would otherwise judge the fixture as an ungated
 * agent session and fail `enforcement gate liveness`, where CI (no session) skips it.
 */
export function outsideAgentSession(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const out = { ...env };
  delete out.CLAUDECODE;
  delete out.CODEX_THREAD_ID;
  return out;
}

export function cliFixtureEnv(cwd: string): NodeJS.ProcessEnv {
  const state = join(cwd, ".kit-test-agent-state");
  const codex = join(state, "codex");
  const dockerHost =
    process.platform === "win32"
      ? `npipe:////./pipe/kit-cli-fixture-${process.pid}`
      : `unix://${join(tmpdir(), `kit-cli-fixture-${process.pid}.sock`)}`;
  return {
    ...outsideAgentSession(),
    // Fixture commands must not inspect the developer's agent rules or Docker inventory.
    HOME: state,
    USERPROFILE: state,
    CLAUDE_CONFIG_DIR: join(state, "claude"),
    CODEX_HOME: codex,
    KIT_CODEX_DIR: codex,
    DOCKER_CONFIG: join(state, "docker"),
    DOCKER_CONTEXT: "",
    DOCKER_HOST: dockerHost,
  };
}

/** Run the kit CLI in a given directory, capturing output and exit code. */
export async function runCli(
  args: string[],
  cwd: string,
  env: Record<string, string> = {},
  timeoutMs = 30_000,
): Promise<CliResult> {
  // Commands such as `kit setup` install lifecycle hooks. Keep those writes in
  // the disposable fixture instead of touching the developer's real agent config.
  const agentStateDir = join(cwd, ".kit-test-agent-state");
  await mkdir(agentStateDir, { recursive: true });
  try {
    const { stdout, stderr } = await exec(process.execPath, [CLI_PATH, ...args], {
      cwd,
      env: {
        ...cliFixtureEnv(cwd),
        // Disable governance to avoid budget state side-effects
        KIT_CLAUDE_SETTINGS: join(agentStateDir, "claude-settings.json"),
        KIT_CODEX_HOOKS: join(agentStateDir, "codex-hooks.json"),
        KIT_MEMORY_HOOK_MARKER: join(agentStateDir, "claude-marker"),
        KIT_CODEX_MEMORY_HOOK_MARKER: join(agentStateDir, "codex-marker"),
        KIT_MEMORY_DB: join(agentStateDir, "memory.db"),
        ...env,
      },
      timeout: timeoutMs,
    });
    return { exitCode: 0, stdout: stdout ?? "", stderr: stderr ?? "" };
  } catch (err: unknown) {
    const e = err as { code?: number; killed?: boolean; stdout?: string; stderr?: string };
    // A killed child has no exit code. Say so, or a timeout reads as an ordinary exit 1.
    const killed = e.killed ? `\n[runCli] killed after ${timeoutMs} ms (timeout)` : "";
    return {
      exitCode: typeof e.code === "number" ? e.code : 1,
      stdout: e.stdout ?? "",
      stderr: (e.stderr ?? "") + killed,
    };
  }
}

// Standard .gitignore content for temp dirs so the security check passes
export const GITIGNORE_CONTENT = `.env
.env.local
.env.*.local
.env.keys
`;
