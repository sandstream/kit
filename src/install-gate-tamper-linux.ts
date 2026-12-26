/**
 * Linux host tampering, the twin of the Windows and macOS rows in `install-gate-tamper.ts`.
 *
 * A honeypot bot's post-login playbook (kit-research `weak-password-honeypot-xorddos-vs-kit`) ran
 * 18 command shapes through `gate-bash`; 16 passed with exit 0. The host-tampering ones are refused
 * here, with the same refuse-and-ask-the-person reply:
 *
 *   - a system service stopped, disabled or masked (`systemctl stop|disable|mask|kill`, `service
 *     <unit> stop`). Any system unit, not a list of security units: the bot stopped `aegis` and
 *     `YDService`, cloud agents whose names no list would carry, so a name list fails open on the
 *     next vendor. `systemctl --user` acts on the user's own session services and passes;
 *   - the firewall turned off (`ufw disable`; `systemctl stop firewalld` is a stopped unit);
 *   - a file made immutable (`chattr +i`, `chattr =…i…`), which locks a later fix out;
 *   - a write to the boot and schedule paths: `/etc/cron*`, `/etc/crontab`, `/etc/init.d`,
 *     `/etc/rc*.d`, `/etc/rc.local` and `/etc/systemd/system`, by a redirect, `tee`, `sed -i`,
 *     `cp`, `mv`, `install`, `ln` or `rsync`;
 *   - a write to `/etc/sudoers` or `/etc/sudoers.d` (also under macOS's `/private`): one line there
 *     lets every later command run as root with no password;
 *   - a system binary replaced: any `mv` operand, or a `cp`/`install`/`ln`/`rsync`/`tee`/redirect
 *     destination, under `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`. `/usr/local/bin` is where a
 *     user installs their own tools, and passes.
 *
 * Paths are read as POSIX paths, normalised (`/etc/../etc/crontab`), and resolved against a literal
 * `cd /dir` earlier in the same command. A scratch copy (`<tmp>/etc/crontab`) is not the host's
 * and passes. Not measured, so not refused: `iptables -F`, `crontab <file>` and `shutdown`.
 */
import { posix } from "node:path";
import { bin } from "./install-gate-hooks.js";

/** What was caught: the class of control, and the command as the refusal names it. */
interface LinuxTamper {
  kind: string;
  named: string;
}

const SERVICE_STOPPED = "system service stopped";
const BOOT_PATH = "boot or schedule path written";
const SYSTEM_BIN = "system binary replaced";
const SUDO_RULE = "sudo rule written";

const STOP_VERBS = new Set(["stop", "disable", "mask", "kill"]);
const BOOT_PATHS = /^\/etc\/(?:cron[^/]*|init\.d|rc[0-6s]?\.d|rc\.local|systemd\/system)(?:\/|$)/;
const SUDO_PATHS = /^(?:\/private)?\/etc\/sudoers(?:\.d)?(?:\/|$)/;
const BIN_PATHS = /^\/(?:usr\/)?s?bin(?:\/|$)/;
const COPIERS = new Set(["cp", "install", "ln", "rsync", "tee", "mv"]);
/** Options of the copiers that take the next word as a value and name no path. */
const VALUE_OPTIONS = new Set(["-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix"]);

/** The heads this module reads, so a wrapper (`sudo`, `nohup`) is followed to them. */
export const LINUX_TAMPER_HEADS = new Set([
  "systemctl",
  "service",
  "ufw",
  "chattr",
  "sed",
  ...COPIERS,
]);

/** An absolute, normalised POSIX path for `word`, resolved against `cwd`; null when unknown. */
function hostPath(word: string, cwd: string | null): string | null {
  if (word.startsWith("/")) return posix.normalize(word);
  if (cwd === null || /^[~$`]/.test(word)) return null;
  return posix.normalize(posix.join(cwd, word));
}

function pathKind(path: string | null, binToo: boolean): string | null {
  if (path === null) return null;
  if (BOOT_PATHS.test(path)) return BOOT_PATH;
  if (SUDO_PATHS.test(path)) return SUDO_RULE;
  return binToo && BIN_PATHS.test(path) ? SYSTEM_BIN : null;
}

/** Redirect targets: `> f`, `>> f`, `>f`, `2>f`, `&>f`. */
function redirectTargets(words: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const m = /^(?:\d*|&)>{1,2}\|?(.*)$/.exec(words[i]);
    if (!m) continue;
    if (m[1]) out.push(m[1]);
    else if (words[i + 1] !== undefined) out.push(words[++i]);
  }
  return out;
}

function operands(args: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--") return [...out, ...args.slice(i + 1)];
    if (VALUE_OPTIONS.has(args[i])) i++;
    else if (!args[i].startsWith("-")) out.push(args[i]);
  }
  return out;
}

/** The paths a command writes: a copier's destination (every `mv` operand), `sed -i`'s files. */
function writtenPaths(head: string, args: readonly string[]): string[] {
  const ops = operands(args);
  const target = args.find((a) => /^--target-directory=/.test(a))?.split("=")[1];
  const t = args.indexOf("-t");
  const dir = target ?? (t >= 0 ? args[t + 1] : undefined);
  if (head === "mv") return dir ? [...ops, dir] : ops; // renaming a system binary away replaces it
  if (head === "tee") return ops;
  if (head === "sed")
    return args.some((a) => /^-[a-zA-Z]*i|^--in-place/.test(a)) ? ops.slice(1) : [];
  if (dir) return [dir];
  return ops.length > 1 ? ops.slice(-1) : [];
}

function serviceStopped(head: string, args: readonly string[]): boolean {
  if (head === "service") return STOP_VERBS.has(args[1] ?? "");
  if (head !== "systemctl" || args.includes("--user")) return false;
  const verb = args.find((a) => !a.startsWith("-"));
  return verb !== undefined && STOP_VERBS.has(verb);
}

function immutable(head: string, args: readonly string[]): boolean {
  return head === "chattr" && args.some((a) => /^(?:\+|=)[a-zA-Z]*i/.test(a));
}

/** The paths one command's words write: redirect targets, a copier's destination, `sed -i`'s files. */
export function writtenTargets(words: readonly string[]): string[] {
  const head = bin(words[0] ?? "");
  const args = words.slice(1);
  return [
    ...redirectTargets(words),
    ...(COPIERS.has(head) || head === "sed" ? writtenPaths(head, args) : []),
  ];
}

/** The Linux tampering in one command's words (wrappers already removed), or null. Pure. */
export function linuxTamper(words: readonly string[], cwd: string | null): LinuxTamper | null {
  const head = bin(words[0] ?? "");
  const args = words.slice(1);
  const named = words.join(" ");
  if (serviceStopped(head, args)) return { kind: SERVICE_STOPPED, named };
  if (head === "ufw" && args.includes("disable")) return { kind: "firewall turned off", named };
  if (immutable(head, args)) return { kind: "file made immutable", named };
  for (const word of writtenTargets(words)) {
    const kind = pathKind(hostPath(word, cwd), true);
    if (kind) return { kind, named };
  }
  return null;
}

/** `cd /dir` moves the directory later relative paths are read against; anything else is unknown. */
export function cdTarget(words: readonly string[], cwd: string | null): string | null | undefined {
  if (bin(words[0] ?? "") !== "cd") return undefined;
  const arg = words.slice(1).find((w) => !w.startsWith("-"));
  return arg === undefined ? null : hostPath(arg, cwd);
}
