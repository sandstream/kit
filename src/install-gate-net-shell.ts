/**
 * A network connection that an interpreter reads its program from.
 *
 * `curl … | bash` was refused and the same text over a raw socket was not: `nc host 80 | sh`,
 * `openssl s_client … | sh`, `bash < /dev/tcp/host/80`, and a listener or client that starts a
 * shell itself (`nc -l 80 -e /bin/sh`, `socat TCP:… EXEC:bash`). kit-research
 * `eim1-incident-vs-kit`: an agent's commands were forwarded to a machine with more access.
 *
 * A port check (`nc -z`, `bash -c 'echo > /dev/tcp/localhost/5432'`), a socket written to a file
 * and a plain port forward (`socat TCP-LISTEN:… TCP:…`) run nothing and are not hits.
 *
 * Not covered: a shell joined to a socket through a named pipe (`mkfifo`), a file descriptor
 * opened earlier (`exec 5<>/dev/tcp/…`), a program written in another language, and what
 * `ssh host` sends back.
 *
 * Read without execution. Pure.
 */
import { bin } from "./install-gate-hooks.js";

const NETCAT = new Set(["nc", "ncat", "netcat", "nc.openbsd", "nc.traditional"]);
/** A socat address that reaches another machine or waits for one. */
const SOCAT_NET = /^(?:tcp|udp|sctp|openssl|ssl|socks|proxy|vsock)[\w-]*:/i;
const SOCAT_STDOUT = /^(?:-|stdio|stdout)(?:,|$)/i;
const SOCAT_RUN = /^(?:exec|system|shell)(?::([^,]*)|,|$)/i;
const NET_DEVICE = /^\/dev\/(?:tcp|udp)\//;
const WINDOWS_SHELL = /^(?:cmd|powershell|pwsh)(?:\.exe)?$/i;

/** Does this command line start a shell that reads its program from stdin? */
export type RunsStdin = (command: string) => boolean;

/** The program behind `nc -e <program>`, `-c <command>`, `--exec` or `--sh-exec`, if any. */
function netcatProgram(args: readonly string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    const long = /^--(?:sh-)?exec(?:=(.*))?$/.exec(args[i]!);
    if (long) return long[1] ?? args[i + 1] ?? null;
    if (/^-[A-Za-z]*[ec]$/.test(args[i]!)) return args[i + 1] ?? null;
  }
  return null;
}

function socatProgram(args: readonly string[]): string | null {
  if (!args.some((a) => SOCAT_NET.test(a))) return null;
  for (const a of args) {
    const run = SOCAT_RUN.exec(a);
    if (run) return run[1] || "sh"; // `SHELL` with no command is the login shell
  }
  return null;
}

/** The shell a socket tool hands its connection to, as `tool` and `shell`, or null. */
export function socketShell(
  head: string,
  args: readonly string[],
  runsStdin: RunsStdin,
): { tool: string; shell: string } | null {
  const program = NETCAT.has(head)
    ? netcatProgram(args)
    : head === "socat"
      ? socatProgram(args)
      : null;
  if (!program) return null;
  const shell = bin(program.trim().split(/\s+/)[0]!);
  return WINDOWS_SHELL.test(shell) || runsStdin(program) ? { tool: head, shell } : null;
}

/** The name of a stage whose stdout is what a network peer sent, or null. */
export function socketReader(head: string, args: readonly string[]): string | null {
  if (NETCAT.has(head)) return args.some((a) => /^-[A-Za-z]*z/.test(a)) ? null : head;
  if (head === "openssl") return args[0] === "s_client" ? "openssl s_client" : null;
  if (head !== "socat") return null;
  const both = args.some((a) => SOCAT_NET.test(a)) && args.some((a) => SOCAT_STDOUT.test(a));
  return both ? head : null;
}

/** The first redirect target that is bash's network device (`/dev/tcp/host/port`), named short. */
export function deviceRedirect(targets: readonly string[]): string | null {
  const found = targets.find((t) => NET_DEVICE.test(t));
  return found ? found.slice(0, "/dev/tcp".length) : null;
}
