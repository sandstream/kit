/**
 * Container and remote carriers: commands that run another command inside a container or on
 * another host.
 *
 * kit-research `elastic-agentic-offensive-frameworks-telemetry-vs-kit` (O1): `gate-bash` refused
 * `claude --dangerously-skip-permissions`, but passed the same agent started through
 * `docker exec w …`, `docker run img sh -c '…'`, `docker compose exec`, `podman exec`,
 * `kubectl exec p -- …` and `ssh host …`, the Cairn and PentAGI shape (a dispatcher starts a
 * worker that runs a coding agent with its approvals off). The container shares the host's network
 * and often its Docker socket, so an agent there still runs commands nobody approves.
 *
 * Only the nested-agent reader opts in (`CommandReader.remote`). Install triage and the GitHub
 * token actions do not read inside a container or on another host: the token, the registry and the
 * file system there are not this session's.
 *
 * Read:
 *   - `docker|podman|nerdctl exec|run …` and `… container exec|run …`: the command after the
 *     container or image, found as the first word a reader knows, like `sudo`'s;
 *   - `docker|podman|nerdctl compose … exec|run …` and `docker-compose|podman-compose exec|run …`;
 *   - `kubectl exec|run … -- <cmd …>`;
 *   - `ssh [options] <host> <cmd …>`: ssh joins the words with spaces and the remote shell runs
 *     them, so they are read as one command string.
 */

/** What a remote carrier runs: words read like `sudo`'s tail, or a string a shell runs. */
export type RemoteCommand = { words: string[] } | { text: string };

const ENGINES = new Set(["docker", "podman", "nerdctl"]);
const COMPOSE = new Set(["docker-compose", "podman-compose"]);
const RUNS = new Set(["exec", "run"]);
/** Engine options before the subcommand that take a separate value (`docker -H tcp://x exec`). */
const ENGINE_VALUE_OPTIONS = new Set(["-H", "--host", "-c", "--context", "--config", "-l"]);
/** Compose options before `exec|run` that take a separate value. */
const COMPOSE_VALUE_OPTIONS = new Set(["-f", "--file", "-p", "--project-name", "--env-file"])
  .add("--profile")
  .add("--ansi");
/** `exec` options before the container that take a separate value. */
const EXEC_VALUE_OPTIONS = new Set(["-e", "--env", "--env-file", "-u", "--user"])
  .add("-w")
  .add("--workdir")
  .add("--index")
  .add("--detach-keys");
/** ssh options that take a value (OpenSSH `ssh(1)` synopsis). */
const SSH_VALUE_LETTERS = "BbcDEeFIiJLlmOoPpQRSWw";

/** The heads `remoteCommand` reads. */
export const REMOTE_CARRIERS = new Set([...ENGINES, ...COMPOSE, "kubectl", "ssh"]);

/** The index of the first word that is not an option, skipping the values of `valued`. */
function firstWord(args: readonly string[], valued: ReadonlySet<string>, from = 0): number {
  for (let i = from; i < args.length; i++) {
    const a = args[i]!;
    if (!a.startsWith("-")) return i;
    if (valued.has(a)) i++;
  }
  return -1;
}

/**
 * The words after `exec|run` at `at`. After `exec` the container or service comes first and is no
 * command: `docker compose exec agent rm -f x` runs `rm`, not an `agent` program with `-f`.
 */
function inside(args: readonly string[], at: number): string[] {
  const container = args[at] === "exec" ? firstWord(args, EXEC_VALUE_OPTIONS, at + 1) : -1;
  return args.filter((_, i) => i > at && i !== container);
}

/** `compose [opts] exec|run …`: the words after `exec|run`. */
function compose(args: readonly string[]): RemoteCommand | null {
  const at = firstWord(args, COMPOSE_VALUE_OPTIONS);
  return at >= 0 && RUNS.has(args[at]!) ? { words: inside(args, at) } : null;
}

/** `docker [opts] exec|run …`, `docker container exec|run …` and `docker compose exec|run …`. */
function engine(args: readonly string[]): RemoteCommand | null {
  const at = firstWord(args, ENGINE_VALUE_OPTIONS);
  const sub = at < 0 ? "" : args[at]!;
  if (RUNS.has(sub)) return { words: inside(args, at) };
  if (sub === "compose") return compose(args.slice(at + 1));
  const next = sub === "container" ? firstWord(args, ENGINE_VALUE_OPTIONS, at + 1) : -1;
  return next >= 0 && RUNS.has(args[next]!) ? { words: inside(args, next) } : null;
}

/** `kubectl … exec|run … -- <cmd …>`: without `--`, kubectl starts no command of the agent's. */
function kubectl(args: readonly string[]): RemoteCommand | null {
  const end = args.indexOf("--");
  if (end < 0 || !args.slice(0, end).some((a) => RUNS.has(a))) return null;
  return { words: args.slice(end + 1) };
}

/** How many words an ssh option takes: 1, or 2 when its value is the next word. */
function sshOptionWidth(token: string): number {
  for (let i = 1; i < token.length; i++) {
    if (SSH_VALUE_LETTERS.includes(token[i]!)) return i === token.length - 1 ? 2 : 1;
  }
  return 1;
}

/** `ssh [opts] host cmd …`: the remote shell runs the words joined by spaces. */
function ssh(args: readonly string[]): RemoteCommand | null {
  let i = 0;
  while (i < args.length && args[i]!.startsWith("-") && args[i] !== "--")
    i += sshOptionWidth(args[i]!);
  if (args[i] === "--") i++;
  const rest = args.slice(i + 1);
  return rest.length ? { text: rest.join(" ") } : null;
}

/** The command a container or remote carrier runs, or null. `head` is a bare command name. */
export function remoteCommand(head: string, args: readonly string[]): RemoteCommand | null {
  if (ENGINES.has(head)) return engine(args);
  if (COMPOSE.has(head)) return compose(args);
  if (head === "kubectl") return kubectl(args);
  return head === "ssh" ? ssh(args) : null;
}
