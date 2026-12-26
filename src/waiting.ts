/**
 * Which agent sessions wait for a person, what each one asks, and where it is.
 *
 * A person with several agents open loses track of which window asked what. PAL holds work that is
 * open, but not which session waits for the answer, and its history is kept for ever; a question
 * lives for minutes. So each session has one small file under `~/.kit/waiting`, replaced on every
 * turn and removed when the person answers. `kit waiting` lists them, and PAL's list points here.
 *
 * The harness's own hooks write it (`kit memory hook waiting`, wired by `kit waiting on`):
 *   - the end of a turn: the `needs:` line (src/memory/turn-end-needs.ts), else the last question in
 *     the message, else "done";
 *   - Claude Code's notices that it asks for permission or waits for input;
 *   - a new prompt from the person removes it, and so does clearing the session.
 *
 * kit reads what the agent said and judges nothing (ADR-0007). Secrets are masked before the text is
 * saved. Everything here fails open: a hook that cannot write never holds a turn up.
 *
 * Not seen: sessions in the cloud, on another machine, and harnesses without these hooks.
 */
import { createHash } from "node:crypto";
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { sanitizeDisplayText } from "./display-text.js";

export type WaitingHarness = "claude" | "codex";
/** In the order a person should take them. `done` asks nothing: the turn ended. */
const KINDS = ["permission", "decision", "answer", "review", "done"] as const;
export type WaitingKind = (typeof KINDS)[number];

export interface WaitingSession {
  harness: WaitingHarness;
  session: string;
  kind: WaitingKind;
  /** What it asks, one line, secrets masked. */
  text: string;
  cwd: string;
  /** The program the session runs in, when the environment says it. */
  app?: string;
  since: string;
  transcript?: string;
}

const SESSION = /^[\w-]{1,128}$/;
const NEEDS = /^needs: (none|answer|review|decision)(?: (?:—|-) (\S.*))?$/;
const TEXT_MAX = 160;
const MAX_FILES = 500;
const DAY = 24 * 3_600_000;
const KEEP_MS = 14 * DAY;
const KEEP_DONE_MS = 2 * DAY;
/** A transcript that grew this long after a permission question means that it was answered. */
const MOVED_ON_MS = 5_000;

const waitingDir = (): string => join(homedir(), ".kit", "waiting");

function shortText(text: string): string {
  const line = sanitizeDisplayText(text).replace(/\s+/g, " ").trim();
  return line.length > TEXT_MAX ? `${line.slice(0, TEXT_MAX - 1)}…` : line;
}

/** The last question in the end of a message, without what comes before it on the line. */
function lastQuestion(lines: string[]): string | undefined {
  const line = lines
    .slice(-6)
    .filter((l) => l.includes("?"))
    .at(-1);
  if (!line) return undefined;
  const upTo = line.slice(0, line.lastIndexOf("?") + 1);
  const start = Math.max(...[". ", "! ", "? ", ": "].map((end) => upTo.lastIndexOf(end)));
  return upTo.slice(start + 1);
}

/** What the final message of a turn asks for, or null when it says `needs: none`. Pure. */
export function readTurnEnd(message: string): Pick<WaitingSession, "kind" | "text"> | null {
  const lines = message.split(/\r?\n/).flatMap((l) => l.trim() || []);
  const needs = NEEDS.exec(lines.at(-1) ?? "");
  if (needs?.[1] === "none") return null;
  const before = needs ? lines.slice(0, -1) : lines;
  const question = lastQuestion(before);
  if (needs)
    return {
      kind: needs[1] as WaitingKind,
      text: shortText(needs[2] ?? question ?? before.at(-1) ?? ""),
    };
  return question
    ? { kind: "answer", text: shortText(question) }
    : { kind: "done", text: shortText(lines[0] ?? "") };
}

const NOTICES: Record<string, WaitingKind> = {
  permission_prompt: "permission",
  elicitation_dialog: "answer",
  agent_needs_input: "answer",
  idle_prompt: "answer",
};

/** The program the hook's environment names. Cursor's terminal calls itself `vscode`. */
export function appOf(env: NodeJS.ProcessEnv): string | undefined {
  if (env.CLAUDE_CODE_ENTRYPOINT === "claude-desktop") return "Claude app";
  if (env.CURSOR_TRACE_ID) return "Cursor";
  const known: Record<string, string> = {
    vscode: "VS Code",
    "iTerm.app": "iTerm",
    Apple_Terminal: "Terminal",
    WarpTerminal: "Warp",
    ghostty: "Ghostty",
    WezTerm: "WezTerm",
  };
  if (env.CLAUDE_CODE_ENTRYPOINT === "claude-vscode") return known.vscode;
  return known[env.TERM_PROGRAM ?? ""] ?? (env.WT_SESSION ? "Windows Terminal" : undefined);
}

function fileOf(harness: WaitingHarness, session: string): string {
  const id = createHash("sha256").update(session).digest("hex").slice(0, 24);
  return join(waitingDir(), `${harness}-${id}.json`);
}

export function forgetWaiting(harness: WaitingHarness, session: string): void {
  rmSync(fileOf(harness, session), { force: true });
}

function save(entry: WaitingSession): void {
  const path = fileOf(entry.harness, entry.session);
  mkdirSync(waitingDir(), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 });
  renameSync(tmp, path);
}

type Payload = Record<string, unknown>;
const textOf = (v: unknown): string => (typeof v === "string" ? v : "");

/** What this hook event says: a new state, "gone", or "same" for an event that changes nothing. */
function readEvent(p: Payload, known: boolean) {
  switch (p.hook_event_name) {
    case "UserPromptSubmit":
      return "gone";
    case "SessionEnd":
      // The question outlives a closed window: the session can be resumed.
      return p.reason === "clear" ? "gone" : "same";
    case "Stop": {
      const message = textOf(p.last_assistant_message);
      return message.trim() ? (readTurnEnd(message) ?? "gone") : "same";
    }
    case "Notification": {
      const type = textOf(p.notification_type);
      const kind = Object.hasOwn(NOTICES, type) ? NOTICES[type] : undefined;
      // The idle notice comes a minute after the turn ended: what that turn asked says more.
      if (!kind || (type === "idle_prompt" && known)) return "same";
      return { kind, text: shortText(textOf(p.message)) };
    }
    default:
      return "same";
  }
}

/** One hook event. Never throws. */
export function recordWaiting(
  harness: WaitingHarness,
  payload: Payload | undefined,
  now: Date = new Date(),
  env: NodeJS.ProcessEnv = process.env,
): void {
  try {
    const session = textOf(payload?.session_id);
    // An event inside a subagent says nothing about the person.
    if (!payload || !SESSION.test(session) || payload.agent_id !== undefined) return;
    const known = readEntry(fileOf(harness, session)) !== null;
    const state = readEvent(payload, known);
    if (state === "same") return;
    if (state === "gone") return forgetWaiting(harness, session);
    const app = appOf(env);
    const transcript = textOf(payload.transcript_path);
    save({
      harness,
      session,
      ...state,
      cwd: textOf(payload.cwd) || process.cwd(),
      ...(app && { app }),
      since: now.toISOString(),
      ...(transcript && { transcript }),
    });
  } catch {
    // Fail open: a list that misses one line is better than a turn that hangs.
  }
}

function readEntry(path: string): WaitingSession | null {
  try {
    const e = JSON.parse(readFileSync(path, "utf8")) as Partial<WaitingSession>;
    const valid =
      (e.harness === "claude" || e.harness === "codex") &&
      SESSION.test(e.session ?? "") &&
      KINDS.includes(e.kind as WaitingKind) &&
      typeof e.text === "string" &&
      typeof e.cwd === "string" &&
      !Number.isNaN(Date.parse(e.since ?? ""));
    return valid ? (e as WaitingSession) : null;
  } catch {
    return null;
  }
}

/** Claude Code fires no event when a permission is given, but the transcript grows. */
function movedOn(e: WaitingSession): boolean {
  if (e.kind !== "permission" || !e.transcript) return false;
  try {
    return statSync(e.transcript).mtimeMs > Date.parse(e.since) + MOVED_ON_MS;
  } catch {
    return false;
  }
}

/** Every session that waits, most pressing first and the longest wait first within a kind. */
export function listWaiting(now: Date = new Date()): WaitingSession[] {
  let names: string[];
  try {
    names = readdirSync(waitingDir()).filter((n) => n.endsWith(".json"));
  } catch {
    return [];
  }
  const fresh = (e: WaitingSession): boolean => {
    const age = now.getTime() - Date.parse(e.since);
    return age < (e.kind === "done" ? KEEP_DONE_MS : KEEP_MS);
  };
  return names
    .slice(0, MAX_FILES)
    .flatMap((n) => readEntry(join(waitingDir(), n)) ?? [])
    .filter((e) => fresh(e) && !movedOn(e))
    .sort(
      (a, b) =>
        KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || Date.parse(a.since) - Date.parse(b.since),
    );
}

/** The sessions that ask something, for the status line. */
export const countWaiting = (): number => listWaiting().filter((e) => e.kind !== "done").length;

/** The command that opens the session again, in its folder. */
export const resumeCommand = (e: WaitingSession): string =>
  e.harness === "claude" ? `claude --resume ${e.session}` : `codex resume ${e.session}`;
