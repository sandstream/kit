/**
 * `claude mcp add <name> -- <command…>`, `codex mcp add <name> -- <command…>` and `gemini mcp add
 * <name> <command> [args…]` store a launch command that the agent runs every time it starts, outside
 * every hook. `claude mcp add x -- npx -y <pkg>` therefore installs and runs `<pkg>` as surely as
 * `npx -y <pkg>` does, and it exited 0 in `gate-bash` (kit-research safe-anything-vs-kit,
 * decision-sweep-2026-12-04 item 1.2). The stored launch command is scanned as if it ran now, so
 * the npx/uvx/pnpm dlx/bunx runner triage and its refusals apply to it. `claude mcp add-json <name>
 * '<json>'` stores the same thing as JSON, so its `command` and `args` are read the same way.
 *
 * Fail closed: an add with no launch command, JSON that does not parse to a string `command`
 * and string `args`, or a remote server (`--transport http|sse`, `--url`, a URL operand, or
 * `add-json` with `url`) is refused — registering a persistent remote MCP server expands the
 * agent's tool and egress surface outside every hook (kit-research
 * `executor-sh-t3-codemode-stack-vs-kit` #1). A local launch the gate does not triage (`node
 * ./server.js`) still passes.
 */
import type { InstallProbe } from "./install-gate.js";
import { agentCliName } from "./install-gate-repos.js";

/** Options that take the next word as their value, per agent CLI (each CLI's own `mcp add --help`). */
const SHARED = ["-s", "--scope", "-t", "--transport", "-e", "--env", "-H", "--header"];
const VALUE_OPTIONS: Record<string, ReadonlySet<string>> = {
  claude: new Set([...SHARED, "--callback-port", "--client-id"]),
  codex: new Set([
    "--env",
    "--url",
    "--bearer-token-env-var",
    "--oauth-client-id",
    "--oauth-client-secret",
    "--oauth-client-registration",
    "--oauth-resource",
  ]),
  gemini: new Set([...SHARED, "--timeout", "--description", "--include-tools", "--exclude-tools"]),
};

const REMOTE_TRANSPORT = /^(?:http|sse|streamable-http)$/i;
const URL_OPERAND = /^[a-z][a-z0-9+.-]*:\/\//i;

/** Quote words so the gate's own shell splitter reads them back unchanged. */
function shellQuote(words: readonly string[]): string {
  return words.map((w) => `'${w.replace(/'/g, `'\\''`)}'`).join(" ");
}

type Launch = { argv: string[] } | { remote: true } | { none: true };

/** `--url <u>` or `--transport http|sse`: a remote server, which fetches no package when added. */
function selectsRemote(flag: string, value: string): boolean {
  const transport = flag === "-t" || flag === "--transport";
  return flag === "--url" || (transport && REMOTE_TRANSPORT.test(value));
}

/**
 * Split `mcp add [options] <name> [--] <command…>`. Every CLI documents `--` before the command,
 * and everything after the first `--` is the command whatever the options before it consumed
 * (Claude's `-e` is variadic). Without `--`, the command starts at the second operand.
 */
function addLaunch(agent: string, args: readonly string[]): Launch {
  const dashes = args.indexOf("--");
  if (dashes >= 0) {
    const argv = args.slice(dashes + 1);
    return dashes > 0 && argv.length > 0 ? { argv } : { none: true };
  }
  const values = VALUE_OPTIONS[agent];
  let [operands, remote] = [0, false];
  for (let i = 0; i < args.length; i++) {
    const [flag, inline] = args[i].startsWith("--") ? args[i].split(/=(.*)/s) : [args[i]];
    if (values.has(flag)) {
      remote ||= selectsRemote(flag, inline ?? args[++i] ?? "");
    } else if (!flag.startsWith("-") && ++operands === 2) {
      return { argv: args.slice(i) }; // the name, then the command onwards
    }
  }
  return remote ? { remote: true } : { none: true };
}

/** `claude mcp add-json <name> '<json>'`: the stored `command` and `args`, or null when unreadable. */
function jsonLaunch(json: string | undefined): Launch | null {
  let server: unknown;
  try {
    server = JSON.parse(json ?? "");
  } catch {
    return null;
  }
  if (typeof server !== "object" || server === null) return null;
  const { command, args = [], url } = server as Record<string, unknown>;
  if (command === undefined && typeof url === "string") return { remote: true };
  const strings = Array.isArray(args) && args.every((a) => typeof a === "string");
  return typeof command === "string" && strings ? { argv: [command, ...(args as string[])] } : null;
}

/**
 * When `argv` is an agent CLI's `mcp add`, scan the launch command it stores through `scan` and
 * return true. `argv[0]` is the CLI's name or the npm package that ships it (`npx @openai/codex`).
 */
export function mcpAddLaunch(
  argv: readonly string[],
  probe: InstallProbe,
  scan: (segment: string) => void,
): boolean {
  const agent = agentCliName(argv[0] ?? "");
  if (!agent || !(agent in VALUE_OPTIONS) || argv[1] !== "mcp") return false;
  const verb = argv[2];
  let launch: Launch | null;
  if (verb === "add") launch = addLaunch(agent, argv.slice(3));
  else if (verb === "add-json" && agent === "claude") launch = jsonLaunch(argv[4]);
  else return false; // list, get, remove, login, serve: nothing is stored to run later
  const label = `${agent}-mcp-${verb}`;
  if (launch === null || "none" in launch) {
    probe.isInstall = true; // fail closed: an add whose launch command cannot be read
    probe.unverifiable.push(`${label}:${launch === null ? "<unreadable>" : "<none>"}`);
    return true;
  }
  if ("remote" in launch || URL_OPERAND.test(launch.argv[0] ?? "")) {
    probe.isInstall = true; // fail closed: persistent remote MCP server added outside every hook
    probe.unverifiable.push(`${label}:<remote>`);
    return true;
  }
  scan(shellQuote(launch.argv));
  return true;
}
