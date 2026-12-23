/**
 * Commands that make a program start again on its own: at log-on, at boot or on a schedule.
 *
 * A remote-access tool seen in a public threat report (kit-research O3) kept itself running with a
 * Windows Run key and a scheduled task. `gate-bash` already refused the Linux form, a write to
 * `/etc/crontab` (`install-gate-tamper-linux.ts`, "boot or schedule path written"), but passed the
 * others with exit 0. An agent's task does not need a program that outlives the session, so these
 * are refused too, with a next step the agent can take: propose the job to the person.
 *
 * Refused:
 *   - a Windows Run or RunOnce value written, under HKCU or HKLM: `reg add …\CurrentVersion\Run`,
 *     PowerShell `New-ItemProperty` / `Set-ItemProperty` (`sp`) on the same keys;
 *   - a scheduled task created: `schtasks /create`, PowerShell `Register-ScheduledTask`;
 *   - a user crontab installed: `crontab <file>`, `crontab -` from a pipe (also
 *     `(crontab -l; echo …) | crontab -`), a bare `crontab` reading standard input, `crontab -e`;
 *   - a macOS launch agent or daemon written (a redirect, `cp`, `mv`, `install`, `ln`, `rsync`,
 *     `tee` or `sed -i` into a `Library/LaunchAgents` or `Library/LaunchDaemons` folder), or
 *     `launchctl load` / `bootstrap` of a plist from anywhere else, which is one a session wrote.
 *     Reloading a plist already in a LaunchAgents folder (a `brew services` agent) passes;
 *   - `kit pr-worker install` and `run`, by any runner (`npx sandstream-kit`, `node dist/cli.js`):
 *     it schedules an agent with the person's logins. `status`, `remove` and its own `--dry-run` pass.
 *
 * Allowed: read-only forms (`crontab -l`, `crontab -r`, `schtasks /query`, `reg query`,
 * `Get-ItemProperty`, `launchctl list`) and registry writes outside the start-up keys.
 * Read without execution, through the carriers `install-gate-tamper.ts` reads.
 */
import { bin } from "./install-gate-hooks.js";
import { readCommand, type Tamper, type WordsReader } from "./install-gate-tamper.js";
import { writtenTargets } from "./install-gate-tamper-linux.js";

const RUN_KEY = "start-up Run key written";
const SCHEDULED_TASK = "scheduled task created";
const USER_CRONTAB = "user crontab installed";
const LAUNCH_AGENT = "launch agent written";
const LAUNCH_LOADED = "launch agent loaded";
const PR_WORKER = "pull request worker scheduled or started";

/**
 * `…\CurrentVersion\Run`, `RunOnce`, `RunOnceEx`, `RunServices[Once]` and
 * `…\Policies\Explorer\Run`, with or without the backslashes a POSIX shell drops from an unquoted word.
 */
const RUN_KEYS =
  /currentversion[\\/]*(?:policies[\\/]*explorer[\\/]*)?run(?:once(?:ex)?|services(?:once)?)?(?![a-z])/i;
const PS_REGISTRY_WRITERS = new Set(["new-itemproperty", "set-itemproperty", "sp"]);
/** `crontab` options that only read, remove or check a crontab. */
const CRONTAB_READS = new Set(["-l", "-r", "-T", "-V", "--help", "-h"]);
const LAUNCH_DIR = /(?:^|[\\/])Library[\\/]+Launch(?:Agents|Daemons)(?:[\\/]|$)/i;

function runKey(head: string, args: string[]): boolean {
  if (head === "reg") return /^add$/i.test(args[0] ?? "") && RUN_KEYS.test(args[1] ?? "");
  return PS_REGISTRY_WRITERS.has(head) && args.some((a) => RUN_KEYS.test(a));
}

function scheduledTask(head: string, args: string[]): boolean {
  if (head === "register-scheduledtask") return true;
  return head === "schtasks" && args.some((a) => /^[/-]create$/i.test(a));
}

/** `crontab` that installs a crontab: a file operand, `-` (stdin), no operand at all, or `-e`. */
function crontabInstall(head: string, args: string[]): boolean {
  if (head !== "crontab") return false;
  const rest = args.filter((a, i) => a !== "-u" && args[i - 1] !== "-u" && a !== "-i");
  return !rest.some((a) => CRONTAB_READS.has(a));
}

/** `launchctl load|bootstrap <plist>` of a plist outside a LaunchAgents/LaunchDaemons folder. */
function launchLoaded(head: string, args: string[]): boolean {
  if (head !== "launchctl" || !/^(?:load|bootstrap)$/i.test(args[0] ?? "")) return false;
  return args.slice(1).some((a) => /\.plist$/i.test(a) && !LAUNCH_DIR.test(a));
}

/** What can start kit: its own names, a package runner, or node with the path of its entry file. */
const KIT_RUNNERS = [
  ...["kit", "sandstream-kit", "npx", "pnpx", "bunx", "npm", "pnpm", "yarn", "bun"],
  ...["node", "tsx"],
];

/** Programs that give a command a terminal of its own, so a person's prompt seems answerable. */
export const TERMINAL_WRAPPERS = ["script", "unbuffer", "expect", "tmux", "screen"];
const PR_WORKER_START = /\bpr-worker((?:\s+-\S+)*\s+(?:install|run)(?!\S)[^;&|\n()`#<>]*)/g;

/** Whether kit itself reads `--dry-run` among the words after `pr-worker`. */
function isDry(words: string[]): boolean {
  const end = words.indexOf("--");
  return (end < 0 ? words : words.slice(0, end)).includes("--dry-run");
}

/**
 * Whether `text` holds a `pr-worker install|run` that is not a preview. Each one needs its own
 * `--dry-run`, before the end of its command: another command's does not count.
 */
function startsWorker(text: string): boolean {
  return [...text.replace(/['"\\]/g, "").matchAll(PR_WORKER_START)].some(
    ([, rest]) => !isDry(rest!.trim().split(/\s+/)),
  );
}

/**
 * `pr-worker install|run`, with any flags between; its own `--dry-run` writes nothing. A terminal
 * wrapper's other arguments are the wrapper's (`script -qc '…' -- --dry-run` names a file), so each
 * argument is read alone, and all of them together for a command given as separate words.
 */
function prWorker(head: string, args: string[]): boolean {
  if (TERMINAL_WRAPPERS.includes(head)) return [...args, args.join(" ")].some(startsWorker);
  if (!KIT_RUNNERS.includes(head)) return false;
  const at = args.indexOf("pr-worker");
  const rest = args.slice(at + 1);
  if (at < 0 || !["install", "run"].includes(rest.find((a) => !a.startsWith("-")) ?? "")) {
    return false;
  }
  // `npm exec` keeps a flag for itself unless `--` comes before the command.
  return !isDry(rest) || (head === "npm" && !args.slice(0, at).includes("--"));
}

function persistence(words: string[]): Tamper | null {
  const head = bin(words[0] ?? "");
  const args = words.slice(1);
  const named = words.join(" ");
  if (runKey(head, args)) return { kind: RUN_KEY, named };
  if (scheduledTask(head, args)) return { kind: SCHEDULED_TASK, named };
  if (crontabInstall(head, args)) return { kind: USER_CRONTAB, named };
  if (launchLoaded(head, args)) return { kind: LAUNCH_LOADED, named };
  if (prWorker(head, args)) return { kind: PR_WORKER, named };
  if (writtenTargets(words).some((p) => LAUNCH_DIR.test(p))) return { kind: LAUNCH_AGENT, named };
  return null;
}

const PERSISTENCE: WordsReader = {
  find: (words) => persistence(words),
  heads: new Set([
    "reg",
    ...PS_REGISTRY_WRITERS,
    "schtasks",
    "register-scheduledtask",
    "crontab",
    "launchctl",
    ...KIT_RUNNERS,
    ...TERMINAL_WRAPPERS,
    "cp",
    "mv",
    "install",
    "ln",
    "rsync",
    "tee",
    "sed",
  ]),
};

/** The start-up, schedule or launch-agent entry `command` installs, with its kind, or null. Pure. */
export function persistenceCommand(command: string): Tamper | null {
  return readCommand(command, PERSISTENCE);
}

/** The gate's refusal for `decideBashGate`, read from the command with data-only here-documents removed. */
export function persistenceRefusal(heredocs: {
  command: string;
  expansions: string[];
}): string | null {
  const found = [heredocs.command, ...heredocs.expansions].map(persistenceCommand).find(Boolean);
  if (!found) return null;
  const named = found.named.length > 120 ? `${found.named.slice(0, 117)}...` : found.named;
  return (
    `installs persistence: ${found.kind} (${named}). An agent does not make a program start on ` +
    "its own at log-on, at boot or on a schedule, as with a write to /etc/crontab (fail-closed)"
  );
}
