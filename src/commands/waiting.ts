/**
 * `kit waiting`: which agent sessions wait for you, what they ask, and how to get there
 * (src/waiting.ts). `on` and `off` wire and remove the hooks that keep the list.
 */
import { homedir } from "node:os";
import { basename, sep } from "node:path";
import { sanitizeDisplayText } from "../display-text.js";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { forgetWaiting, listWaiting, resumeCommand, type WaitingSession } from "../waiting.js";

const LABEL = {
  permission: "ALLOW?",
  decision: "DECIDE",
  answer: "ANSWER",
  review: "REVIEW",
  done: "done",
} as const;
const NAME = { claude: "Claude", codex: "Codex" } as const;
const USAGE = "usage: kit waiting [--all] [--json] | on | off | done <number>";

/** How long ago, in the largest whole unit. */
export function waitedFor(since: string, now: number): string {
  const minutes = Math.max(0, Math.floor((now - Date.parse(since)) / 60_000));
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  return hours < 48 ? `${hours} h` : `${Math.floor(hours / 24)} days`;
}

function homePath(path: string): string {
  const home = homedir();
  const shown = path === home || path.startsWith(home + sep) ? `~${path.slice(home.length)}` : path;
  return sanitizeDisplayText(shown);
}

/** The lines for one session: what it asks, then where it is. Pure but for the home folder. */
export function waitingLines(e: WaitingSession, n: number, now: number): string[] {
  const project = sanitizeDisplayText(basename(e.cwd));
  const app = e.app ? ` in ${sanitizeDisplayText(e.app)}` : "";
  const head = `${n}  ${c.bold}${LABEL[e.kind]}${c.reset}  ${project}  ${NAME[e.harness]}${app}  ${waitedFor(e.since, now)}`;
  return [
    head,
    `   ${sanitizeDisplayText(e.text)}`,
    `   ${c.dim}${homePath(e.cwd)}   window closed? ${resumeCommand(e)}${c.reset}`,
  ];
}

function printList(all: WaitingSession[]): boolean {
  const asking = all.filter((e) => e.kind !== "done");
  const shown = hasFlag(process.argv, "--all") ? all : asking;
  const finished = all.length - asking.length;
  if (hasFlag(process.argv, "--json")) {
    console.log(JSON.stringify(shown.map((e) => ({ ...e, resume: resumeCommand(e) }))));
    return true;
  }
  console.log(
    asking.length === 0
      ? "No agent waits for you."
      : `${asking.length} ${asking.length === 1 ? "agent waits" : "agents wait"} for you`,
  );
  const now = Date.now();
  shown.forEach((e, i) => console.log(waitingLines(e, i + 1, now).join("\n")));
  if (finished > 0 && shown.length === asking.length)
    console.log(`${c.dim}${finished} more finished and asked nothing: kit waiting --all${c.reset}`);
  if (all.length === 0)
    console.log(
      `${c.dim}The list is kept by hooks: \`kit waiting on\` wires them. Cloud sessions are not in it.${c.reset}`,
    );
  return true;
}

async function wire(on: boolean): Promise<boolean> {
  const install = await import("../memory/install.js");
  if (!on) {
    const { claude, codex } = install.uninstallWaitingHooks();
    console.log(`${c.green}✓${c.reset} removed ${claude.length + codex.length} hook(s)`);
    return true;
  }
  install.installWaitingHooks();
  console.log(
    `${c.green}✓${c.reset} Claude Code and Codex now tell kit when they wait for you.\n` +
      "  Each answer now ends with a short `needs:` line, which is what the list shows.\n" +
      "  Restart open sessions. In Codex, open /hooks and trust the new hooks.\n" +
      "  See the list with: kit waiting",
  );
  return true;
}

export async function cmdWaiting(): Promise<boolean> {
  const [verb, number, ...rest] = process.argv.slice(3).filter((a) => !a.startsWith("--"));
  if (verb === undefined) return printList(listWaiting());
  if ((verb === "on" || verb === "off") && number === undefined) return wire(verb === "on");
  if (verb !== "done" || rest.length > 0 || !/^\d{1,3}$/.test(number ?? "")) {
    console.error(USAGE);
    process.exitCode = 2;
    return false;
  }
  const entry = listWaiting()[Number(number) - 1];
  if (!entry) {
    console.error(`no line ${number}: run kit waiting --all`);
    return false;
  }
  forgetWaiting(entry.harness, entry.session);
  console.log(`${c.green}✓${c.reset} removed: ${sanitizeDisplayText(entry.text)}`);
  return true;
}
