/**
 * The schedule entry of `kit pr-worker`: what each operating system needs so that one command runs
 * every five minutes, and the commands that start, stop and look for it.
 *
 *   - macOS: a launchd user agent in `~/Library/LaunchAgents`;
 *   - Linux: a systemd user service with a timer, or a line in the user's crontab without systemd;
 *   - Windows: a Task Scheduler task that runs while the person is signed in.
 *
 * The entry holds the path of node, the path of kit and an id. It holds no token and no
 * environment: the worker reads what it needs from its own folder. Everything here is pure; paths
 * and ids are data that each format quotes for itself, and no shell string is run by kit.
 */
import { join } from "node:path";
import { launchdPlist } from "./watch.js";

export const EVERY_MINUTES = 5;
const NAME = "kit-pr-worker";

export type Scheduler = "launchd" | "systemd" | "cron" | "schtasks";

export interface Entry {
  id: string;
  /** Program and arguments, each a separate word. */
  command: string[];
  /** The worker's own folder. */
  dir: string;
  home: string;
  /** `$XDG_CONFIG_HOME`, when the person sets one. */
  configHome?: string;
  uid?: number;
}

export interface PlannedFile {
  path: string;
  content: string;
  encoding: "utf8" | "utf16le";
}

export interface Step {
  file: string;
  args: string[];
  /** A failure of this step stops nothing (stopping an entry that is not loaded). */
  optional?: boolean;
}

export interface Plan {
  scheduler: Scheduler;
  files: PlannedFile[];
  start: Step[];
  stop: Step[];
  /** Exits 0 when the entry is loaded. */
  query: Step;
}

function launchd(e: Entry): Plan {
  const label = `com.sandstream.${NAME}.${e.id}`;
  const path = join(e.home, "Library", "LaunchAgents", `${label}.plist`);
  const domain = `gui/${e.uid ?? 0}`;
  const logPath = "/dev/null"; // the worker writes and limits its own log
  const content = launchdPlist({ label, command: e.command, cwd: e.dir, logPath, seconds: 300 });
  const stop = { file: "launchctl", args: ["bootout", `${domain}/${label}`], optional: true };
  return {
    scheduler: "launchd",
    files: [{ path, content, encoding: "utf8" }],
    start: [stop, { file: "launchctl", args: ["bootstrap", domain, path] }],
    stop: [stop],
    query: { file: "launchctl", args: ["print", `${domain}/${label}`] },
  };
}

/** One word of `ExecStart=`: quoted, with systemd's own `%` and `$` expansions switched off. */
export function systemdWord(word: string): string {
  const escaped = word.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
  return `"${escaped.replaceAll("%", "%%").replaceAll("$", "$$$$")}"`;
}

function systemd(e: Entry): Plan {
  const unit = `${NAME}-${e.id}`;
  const dir = join(e.configHome || join(e.home, ".config"), "systemd", "user");
  const head = `# Written by \`kit pr-worker install\`\n[Unit]\nDescription=${NAME} ${e.id}\n`;
  const service =
    `${head}\n[Service]\nType=oneshot\nExecStart=${e.command.map(systemdWord).join(" ")}\n` +
    "StandardOutput=null\nStandardError=null\n";
  const timer =
    `${head}\n[Timer]\nOnCalendar=*:0/${EVERY_MINUTES}\n\n` + "[Install]\nWantedBy=timers.target\n";
  const user = (...args: string[]): Step => ({ file: "systemctl", args: ["--user", ...args] });
  return {
    scheduler: "systemd",
    files: [
      { path: join(dir, `${unit}.service`), content: service, encoding: "utf8" },
      { path: join(dir, `${unit}.timer`), content: timer, encoding: "utf8" },
    ],
    start: [user("daemon-reload"), user("enable", "--now", `${unit}.timer`)],
    stop: [
      { ...user("disable", "--now", `${unit}.timer`), optional: true },
      { ...user("stop", `${unit}.service`), optional: true },
    ],
    query: user("is-active", "--quiet", `${unit}.timer`),
  };
}

/** The crontab line. `%` starts standard input in a crontab, also inside quotes. */
export function cronEntry(e: Pick<Entry, "id" | "command">): string {
  const words = e.command.map((w) => `'${w.replaceAll("'", "'\\''")}'`).join(" ");
  const line = `*/${EVERY_MINUTES} * * * * ${words} >/dev/null 2>&1 ${cronMark(e.id)}`;
  return line.replaceAll("%", "\\%");
}

function cronMark(id: string): string {
  return `# ${NAME} ${id}`;
}

/** The crontab with this worker's line replaced by `line`, or removed; other lines stay. */
export function editCrontab(current: string, id: string, line: string | null): string {
  const kept = current.split("\n").filter((l) => !l.endsWith(cronMark(id)));
  while (kept.at(-1) === "") kept.pop();
  const lines = line === null ? kept : [...kept, line];
  return lines.length > 0 ? `${lines.join("\n")}\n` : "";
}

/** One word of a Windows command line, as the C runtime splits it again. */
export function windowsWord(word: string): string {
  return `"${word.replaceAll(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1")}"`;
}

const xml = (s: string): string =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

function schtasks(e: Entry): Plan {
  const task = `\\kit\\${NAME}-${e.id}`;
  const path = join(e.dir, "task.xml");
  const [program = "", ...args] = e.command;
  const content = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Written by kit pr-worker install</Description></RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Repetition><Interval>PT${EVERY_MINUTES}M</Interval></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>${xml(program)}</Command>
      <Arguments>${xml(args.map(windowsWord).join(" "))}</Arguments>
      <WorkingDirectory>${xml(e.dir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`;
  const run = (...rest: string[]): Step => ({ file: "schtasks.exe", args: rest });
  return {
    scheduler: "schtasks",
    files: [{ path, content: `\ufeff${content}`, encoding: "utf16le" }],
    start: [run("/Create", "/TN", task, "/XML", path, "/F")],
    stop: [
      { ...run("/End", "/TN", task), optional: true },
      { ...run("/Delete", "/TN", task, "/F"), optional: true },
    ],
    query: run("/Query", "/TN", task),
  };
}

function cron(e: Entry): Plan {
  // The caller reads the crontab, edits it with `editCrontab` and installs `crontab.new`.
  const path = join(e.dir, "crontab.new");
  const install = { file: "crontab", args: [path] };
  return {
    scheduler: "cron",
    files: [{ path, content: `${cronEntry(e)}\n`, encoding: "utf8" }],
    start: [install],
    stop: [install],
    query: { file: "crontab", args: ["-l"] },
  };
}

export function schedulePlan(scheduler: Scheduler, entry: Entry): Plan {
  if ([entry.id, entry.dir, ...entry.command].some((s) => /[\r\n\0]/.test(s))) {
    throw new Error("a path in the schedule holds a line break");
  }
  return { launchd, systemd, cron, schtasks }[scheduler](entry);
}
