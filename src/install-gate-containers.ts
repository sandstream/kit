/**
 * Containers with full access to the machine that runs them, for `gate-bash` (the owner's decision of
 * 2026-12-26; kit-research `elastic-agentic-offensive-frameworks-telemetry-vs-kit`).
 *
 * A container keeps what runs in it away from the machine. These options take that away, so whatever
 * the image runs can read the owner's keys and change any file, and no gate sees it:
 *   - `--privileged`, on `run`, `create` and `exec`;
 *   - `--cap-add ALL` or `SYS_ADMIN`;
 *   - the machine's whole disk as a volume (`-v /:/host`, `--mount type=bind,source=/,…`);
 *   - the engine's own socket as a volume (`docker.sock`, `podman.sock`), which starts any other
 *     container, a privileged one included.
 *
 * Passing on purpose: a project folder as a volume, ports, users, other capabilities, and help.
 *
 * Not covered: the same settings in a compose file, a devcontainer or a pod, `--pid=host` and
 * `--device`, a path or option the shell fills in later, and a remote engine (`docker -H`), which is
 * read as this machine. Read without execution. Pure.
 */
import { posix } from "node:path";
import type { DeployHit } from "./install-gate-deploys.js";

export const CONTAINER_ENGINES = new Set(["docker", "podman", "nerdctl"]);
const VERBS = new Set(["run", "create", "exec"]);
const FULL_CAPABILITY = /^(?:CAP_)?(?:ALL|SYS_ADMIN)$/i;
const ENGINE_SOCKET = /(?:^|\/)(?:docker|podman)\.sock$/;
/** Engine options before the verb that take a value (`docker --context prod run …`). */
const ENGINE_VALUES = new Set(
  "-c --context -H --host --config -l --log-level -n --namespace -a --address --url --connection".split(
    " ",
  ),
);

/** Options of the verb without a value: the word after one of them is the image. */
const NO_VALUE = /^(?:-[ditPq]+|--(?:rm|detach|init|interactive|tty|read-only|publish-all|quiet))$/;

/** The words after `run`, `create` or `exec`, with the verb, or null for any other command. */
function verbArgs(args: string[]): { verb: string; rest: string[] } | null {
  let i = 0;
  while (i < args.length && (args[i]!.startsWith("-") || args[i] === "container")) {
    i += ENGINE_VALUES.has(args[i]!) ? 2 : 1;
  }
  const verb = args[i] ?? "";
  return VERBS.has(verb) ? { verb, rest: args.slice(i + 1) } : null;
}

/** The machine's side of a volume that gives the container the whole disk or the engine. */
function hostPath(source: string): string | null {
  // normalize, not a pattern: `/./` and `/x/..` are the whole disk too, and it takes linear time.
  const path = posix.normalize(source).replace(/(.)\/$/, "$1");
  return path === "/" || ENGINE_SOCKET.test(path) ? path : null;
}

/** `type=bind,source=/,target=/host`: the source, under either of its names. */
function mountSource(value: string): string {
  return /(?:^|,)(?:source|src)=([^,]*)/.exec(value)?.[1] ?? "";
}

/** What one option gives away, or null. `value` is its value, joined or the next word. */
function fullAccess(option: string, value: string, joined: boolean): string | null {
  if (option === "--privileged") return joined && /^(false|0|f)$/i.test(value) ? null : option;
  if (option === "--cap-add") {
    return value.split(",").some((c) => FULL_CAPABILITY.test(c)) ? `--cap-add ${value}` : null;
  }
  const volume = option === "-v" || option === "--volume";
  if (!volume && option !== "--mount") return null;
  const path = hostPath(volume ? value.split(":")[0]! : mountSource(value));
  return path === null ? null : `${option} ${path}`;
}

/** `--opt=value`, `-v/:/host` and `--opt value` as an option and its value. */
function split(word: string, next = ""): [option: string, value: string, joined: boolean] {
  const eq = word.startsWith("--") ? word.indexOf("=") : -1;
  if (eq > 0) return [word.slice(0, eq), word.slice(eq + 1), true];
  return /^-v./.test(word) ? ["-v", word.slice(2).replace(/^=/, ""), true] : [word, next, false];
}

/**
 * The container command in `head args` that opens the machine, or null. An option after the image
 * belongs to the program inside (`docker run alpine tool --privileged`), so reading stops at the
 * first word that is neither an option nor the value of the option before it.
 */
export function containerHostAccess(head: string, args: string[]): DeployHit | null {
  const command = verbArgs(args);
  if (!command || command.rest.includes("--help")) return null;
  const { verb, rest } = command;
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i]!;
    if (!word.startsWith("-")) {
      const before = rest[i - 1] ?? "";
      if (!before.startsWith("-") || before.includes("=") || NO_VALUE.test(before)) return null;
      continue;
    }
    const given = fullAccess(...split(word, rest[i + 1]));
    if (given) return opens(`${head} ${verb} ${given}`);
  }
  return null;
}

function opens(named: string): DeployHit {
  return {
    kind: "container with full access to the machine",
    named,
    reason:
      `opens this machine: ${named} gives the container full access to it, so what runs inside can ` +
      "read every file and key here (fail-closed)",
  };
}
