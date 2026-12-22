/** Parse and validate installed gate commands before reporting them live. */
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  openSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { WRAPPER_MARKER } from "./kit-wrapper.js";
import { getKitVersionSync } from "./update-check.js";
import { effectiveHookCommand } from "./portable-gate.js";
import { reportedPositionOrLabels, type FindingSource } from "./reported-source-evidence.js";
import { shellSplit } from "./utils/shellSplit.js";

export const GATE_SUBCOMMANDS = [
  "gate-bash",
  "gate-env",
  "gate-egress",
  "gate-fs",
  "gate-limits",
  "gate-mcp",
];

export interface GateCommandObservation {
  command: string;
  file?: string;
  line?: number;
}

export function gateCommandProblemReport(
  observations: readonly GateCommandObservation[],
  opts?: { allowMissingHomeWrapper?: boolean },
): {
  problems: string[];
  problemSources?: FindingSource[];
} {
  const problems: string[] = [];
  const problemSources: FindingSource[] = [];
  for (const { command, file, line } of observations) {
    const commandProblems = hookCommandProblems(command, opts);
    for (const detail of commandProblems) {
      problems.push(detail);
      problemSources.push({
        severity: "high",
        evidence: reportedPositionOrLabels(file, line, "pretooluse-gate-command-cannot-start"),
      });
    }
  }
  return { problems, ...(problems.length > 0 && { problemSources }) };
}

export function commandIncludesSubcommand(command: string, sub: string): boolean {
  try {
    return parseHookCommand(command).includes(sub);
  } catch {
    return command.endsWith(sub) || command.includes(` ${sub}`);
  }
}

export function parseHookCommand(hookCommand: string): string[] {
  // A committed portable gate line is read as the direct command it starts on this machine.
  const command = effectiveHookCommand(hookCommand);
  // POSIX shell escaping treats backslash as an escape. In cmd.exe it is a
  // literal path separator, including outside quotes.
  return shellSplit(process.platform === "win32" ? command.replace(/\\/g, "\\\\") : command);
}

export function expandHomePath(path: string): string {
  if (path === "~") return homedir();
  if (path.startsWith("~/")) return join(homedir(), path.slice(2));
  if (path === "$HOME" || path === "${HOME}") return homedir();
  if (path.startsWith("$HOME/")) return join(homedir(), path.slice("$HOME/".length));
  if (path.startsWith("${HOME}/")) return join(homedir(), path.slice("${HOME}/".length));
  return path;
}

function isExecutable(path: string): boolean {
  if (!existsSync(path)) return false;
  if (process.platform === "win32") return true;
  return (statSync(path).mode & 0o111) !== 0;
}

/** The version of the kit package a CLI entrypoint belongs to, or null when none can be read.
 *  Walks up from the entrypoint to the nearest package.json named for kit; never guesses. */
export function kitVersionAt(cliPath: string): string | null {
  let dir: string;
  try {
    dir = dirname(realpathSync(cliPath));
  } catch {
    return null;
  }
  for (let depth = 0; depth < 5; depth++) {
    try {
      const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf-8")) as {
        name?: string;
        version?: string;
      };
      if (pkg.name === "sandstream-kit") return pkg.version ?? null;
    } catch {
      /* no package.json at this level */
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

/** Far above kit's wrapper script and far below node, which a Windows hook names directly. */
const WRAPPER_READ_LIMIT = 64 * 1024;

/**
 * The text of a wrapper script, or null when `path` is not a regular file, is larger than a wrapper
 * or cannot be read. Checked and read through one descriptor, so the file cannot be swapped in
 * between; `O_NONBLOCK` keeps a named pipe from waiting for a writer (Windows has neither).
 */
export function readWrapperText(path: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const st = fstatSync(fd);
    return st.isFile() && st.size <= WRAPPER_READ_LIMIT ? readFileSync(fd, "utf-8") : null;
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** What is wrong inside kit's own wrapper. Any other program has nothing here to check. */
function managedWrapperProblems(path: string): string[] {
  const body = readWrapperText(path);
  if (!body?.includes(WRAPPER_MARKER)) return [];
  // The CLI line, at the start of a line: an indented gate.js line comes before it.
  const match = body.match(/^exec "([^"]+)" "([^"]+)" "\$@"$/m);
  if (!match) {
    return [`managed kit wrapper is malformed: ${path}. Run: kit agent-config`];
  }
  const [, nodePath, cliPath] = match;
  const problems: string[] = [];
  if (!isExecutable(nodePath)) {
    problems.push(`managed kit wrapper points at missing/non-executable node: ${nodePath}`);
  }
  if (!existsSync(cliPath)) {
    problems.push(`managed kit wrapper points at missing kit CLI: ${cliPath}`);
  } else {
    const wrapped = kitVersionAt(cliPath);
    const running = getKitVersionSync();
    if (wrapped && running !== "unknown" && wrapped !== running) {
      problems.push(
        `managed kit wrapper runs kit ${wrapped} but this kit is ${running}, so hooks and commands may disagree`,
      );
    }
  }
  return problems.map((p) => `${p}. Run: kit agent-config`);
}

export function isHomeKitWrapper(exe: string): boolean {
  if (exe === "%USERPROFILE%\\.kit\\bin\\kit.cmd") return true;
  if (!exe.startsWith("~/") && !exe.startsWith("$HOME/") && !exe.startsWith("${HOME}/")) {
    return false;
  }
  const expanded = expandHomePath(exe);
  return (
    expanded === join(homedir(), ".kit", "bin", "kit") ||
    expanded === join(homedir(), ".kit", "bin", "kit.cmd")
  );
}

function missingTargetProblems(
  exe: string,
  expanded: string,
  opts?: { allowMissingHomeWrapper?: boolean },
): string[] | null {
  if (isExecutable(expanded)) return null;
  if (opts?.allowMissingHomeWrapper && isHomeKitWrapper(exe)) return [];
  return [`hook command target missing or not executable: ${expanded}. Run: kit agent-config`];
}

function nodeEntryProblems(expanded: string, argv: string[]): string[] | null {
  if (!/^node(?:\.exe)?$/i.test(basename(expanded)) || !argv[1] || argv[1].startsWith("-")) {
    return null;
  }
  const entry = expandHomePath(argv[1]);
  if (!isAbsolute(entry) || !existsSync(entry)) {
    return [`hook command kit CLI missing: ${entry}. Run: kit agent-config`];
  }
  return null;
}

export function hookCommandProblems(
  command: string,
  opts?: { allowMissingHomeWrapper?: boolean },
): string[] {
  let argv: string[];
  try {
    argv = parseHookCommand(command);
  } catch (err) {
    return [
      `cannot parse hook command ${JSON.stringify(command)}: ${err instanceof Error ? err.message : String(err)}. Run: kit agent-config`,
    ];
  }
  if (argv.length === 0) return ["empty hook command. Run: kit agent-config"];
  let exe = argv[0];
  if (exe === "exec" && argv[1]) exe = argv[1];
  if (exe === "kit") {
    return [
      "hook command uses bare `kit`; non-login hook shells often lack PATH setup, causing exit 127. Run: kit agent-config",
    ];
  }
  const expanded = expandHomePath(exe);
  if (!isAbsolute(expanded)) {
    return [
      `hook command uses non-absolute executable \`${exe}\`; non-login hook shells may not resolve it. Run: kit agent-config`,
    ];
  }
  // A `/root/…` path is suspicious only when `/root` is NOT this machine's home. That is
  // the case this check was added for: a hook command generated in a root sandbox, carried
  // to a normal account, where the path is unreachable and every gated tool call dies with
  // exit 127. When HOME really IS /root — a root container, which is where agents commonly
  // run — the same path is native and works, so returning here reported a command that
  // starts fine as one that "cannot reliably start", and told the operator to rewrite hooks
  // for /root when /root is exactly where they already pointed. Falling through leaves the
  // `isExecutable` check below, which still catches a genuinely broken /root path.
  if (expanded.startsWith("/root/") && homedir() !== "/root") {
    return [
      `hook command points at ${expanded}, which looks like a root/container path on this machine. Run: kit agent-config in this repo to rewrite hooks for ${homedir()}`,
    ];
  }
  const missing = missingTargetProblems(exe, expanded, opts);
  if (missing !== null) return missing;
  const nodeProblems = nodeEntryProblems(expanded, argv);
  if (nodeProblems !== null) return nodeProblems;
  return managedWrapperProblems(expanded);
}
