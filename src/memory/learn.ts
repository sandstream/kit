/**
 * kit memory learn — deterministically mine the store for RECURRING user
 * instructions worth promoting to a memory rule.
 *
 * Zero-LLM, local, no ML: kit *finds* the pattern by counting verbatim-normalized
 * user messages; *you* decide the rule (record it via `kit memory share` or your
 * rules file). Pattern inspired by recurring-instruction mining — pure counting over
 * the local store, no model call.
 *
 * The signal: a user who says the same thing 3+ times (across sessions, or over
 * and over in one) is telling you something that belongs in memory instead of
 * being re-typed. A message flagged `correction` (it reads like a redirection —
 * "no", "stop", "instead", "nej", "istället") is an even stronger candidate.
 */
import type { DatabaseSync } from "node:sqlite";

export interface LearnCandidate {
  /** Normalized instruction text — the grouping key. */
  normalized: string;
  /** A representative original message (first seen, trimmed). */
  example: string;
  /** Total occurrences across the store. */
  count: number;
  /** Distinct sessions it appeared in — the cross-session recurrence signal. */
  sessions: number;
  /** True if it reads like a correction/redirection (bilingual sv/en). */
  correction: boolean;
  /** The distinct wordings grouped into this row, when there is more than one. */
  variants?: string[];
}

export interface LearnOptions {
  /** Min total occurrences for a candidate (default 3). */
  minCount?: number;
  /** Min distinct sessions (default 1 — off; raise to require cross-session). */
  minSessions?: number;
  /** Max candidates returned (default 20). */
  limit?: number;
}

// Correction / redirection signals — bilingual (this user works in sv + en).
// Word-boundary anchored so "not" doesn't fire inside "notation". Tested against the
// NORMALIZED text, where an apostrophe is a space ("don't" → "don t").
const CORRECTION_RE =
  /\b(no|nope|don'?t|don t|stop|actually|wrong|instead|not that|nej|sluta|fel|inte|istället|igen)\b/i;

// "You forgot to …", "again", "still", "remember to": only in the shapes that redirect,
// so an ordinary sentence ("check again tomorrow", "is the server still running",
// "I remember the old API") does not read as a correction.
const NEG = String.raw`(?:not|no|never|\w*n t|wrong|broken|missing|failing|failed|fails)`;
const REDIRECT_RES = [
  /\byou(?: ve| have| had)? forg[eo]t(?:ten)?\b/i,
  /\bforg[eo]t(?:ten)? to\b/i,
  /\bremember to\b/i,
  new RegExp(String.raw`\bstill ${NEG}\b`, "i"),
  new RegExp(String.raw`\b${NEG}\b.*\bagain\b`, "i"),
  /\b(?:did|doing|done|made|broke|broken) (?:it|that|this|the same \w+) again\b/i,
];

/** True when a normalized user message reads like a correction or redirection. */
export function isCorrection(normalized: string): boolean {
  return CORRECTION_RE.test(normalized) || REDIRECT_RES.some((re) => re.test(normalized));
}

// One- and two-word continuations that say the same thing ("you stopped; don't").
// Grouped under one key so "carry on" ×4 and "continue" ×4 are one row of 8, not two
// rows below the line a person would draw. Exact match on the whole normalized
// message (minus a leading/trailing "please"), so "continue with the refactor" stays
// its own instruction.
const CONTINUATION_KEY = "continue";
const CONTINUATIONS = new Set(["continue", "carry on", "keep going", "go on", "proceed"]);

/** Grouping key: the shared continuation key for a bare continuation, else the text. */
function groupKey(normalized: string): string {
  const bare = normalized.replace(/^(?:please|pls) |(?: please| pls)$/g, "");
  return CONTINUATIONS.has(bare) ? CONTINUATION_KEY : normalized;
}

// An assistant turn that stopped to ask: ends in a question mark (markdown allowed
// after it), or its tail asks for confirmation in so many words.
const CONFIRM_RE =
  /\b(?:should i|shall i|do you want|want me to|would you like|let me know if|ok to proceed|okay to proceed)\b/i;

/** True when an assistant message ended by asking the user a question. */
export function askedToContinue(assistant: string): boolean {
  const tail = assistant.trim().slice(-300);
  return /\?[\s*_`)"']*$/.test(tail) || CONFIRM_RE.test(tail);
}

// A message under this many words is kept only with a recurrence signal (see learnRecurring).
const SHORT_WORDS = 3;
// Distinct sessions that make a short message a pattern rather than chatter.
const SHORT_MIN_SESSIONS = 3;
// Bare acknowledgements: recur in nearly every session, so the 3-session rule would rank
// them above every real correction. Whole message only (normalized), never kept as a
// short message; "ok, but run the tests first" is not bare and is judged normally.
const ACKNOWLEDGEMENTS = new Set([
  "ok",
  "okay",
  "k",
  "yes",
  "y",
  "yep",
  "yeah",
  "sure",
  "thanks",
  "thank you",
  "thx",
  "ty",
  "great",
  "good",
  "nice",
  "cool",
  "looks good",
  "lgtm",
  "perfect",
  "done",
]);

/**
 * Harness scaffolding lands in the store as `type='user'` rows but is NOT something
 * the user typed — injected reminders, slash-command echoes, session-continuation
 * banners, hook output. It recurs every session, so without filtering it dominates
 * `learn`'s ranking and buries the real instructions (found by dogfooding: the top
 * "recurring instructions" were `<system-reminder>`, `/model`, and "Continue from
 * where you left off"). Match STRUCTURAL markers (harness tags, a leading slash
 * command) and a few verbatim harness phrases only — never generic words — so a
 * genuine instruction is never dropped.
 */
const BOILERPLATE_TAG_RE =
  /<\/?(?:system-reminder|local-command-caveat|local-command-stdout|local-command-stderr|command-name|command-message|command-args|untrusted_external_data|github-webhook-activity|task-notification|user-prompt-submit-hook|session-start-hook|bash-input|bash-stdout|bash-stderr)\b/i;

// A message that is *just* a slash-command echo ("/model sonnet", "/clear",
// "/loop 5m /foo"). Anchored to the start so a sentence mentioning a path like
// "/etc/hosts is wrong" is not misread as a command (that still reads as an
// instruction). A lone "/" or "/ something" (space after slash) is not a command.
const SLASH_COMMAND_RE = /^\/[a-z][\w-]*(?:\s|$)/i;

// Claude Code hook output that is stored as a user message: "Stop hook feedback: …",
// "UserPromptSubmit hook success: …", "SessionStart:resume hook success: …", etc.
const HOOK_OUTPUT_RE = /\bhook (?:success|feedback|error|blocked):/i;

// Image placeholder / coordinate note the harness injects for pasted images, e.g.
// "[Image: original 2560x2000 … Multiply coordinates by 1.28 …]" or "[Image #1]".
const IMAGE_NOTE_RE = /^\[image\b/i;

// Verbatim harness phrases (substring, case-insensitive), each specific enough that
// it cannot plausibly be a user instruction.
const BOILERPLATE_PHRASES = [
  "continue from where you left off",
  "this session is being continued from a previous conversation",
  "the messages below were generated by the user while running local commands",
  "the indented items below are stored data",
  "before answering anything project-specific, run",
  "request interrupted by user",
];

/** True when a stored `user` message is harness scaffolding, not a real instruction. */
export function isBoilerplate(raw: string): boolean {
  const s = raw.trim();
  if (!s) return true;
  if (
    BOILERPLATE_TAG_RE.test(s) ||
    SLASH_COMMAND_RE.test(s) ||
    HOOK_OUTPUT_RE.test(s) ||
    IMAGE_NOTE_RE.test(s)
  ) {
    return true;
  }
  const lower = s.toLowerCase();
  return BOILERPLATE_PHRASES.some((p) => lower.includes(p));
}

/**
 * Normalize a user message to a grouping key: lowercase, strip markdown/punctuation,
 * collapse whitespace. Two messages that differ only in casing or punctuation group
 * together; substantively different messages do not.
 */
export function normalizeInstruction(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[`*_>#[\](){}"'.,!?;:/\\-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

interface Group {
  example: string;
  count: number;
  sessions: Set<string>;
  variants: Set<string>;
  short: boolean;
  /** Occurrences that directly followed an assistant turn that asked a question. */
  prompted: number;
}

interface Row {
  type: string;
  content: string;
  session_id: string;
  quarantined: number;
}

/** Fold one user message into its group; boilerplate and context dumps are not counted. */
function addMessage(groups: Map<string, Group>, r: Row, prompted: boolean): void {
  if (isBoilerplate(r.content)) return; // harness scaffolding, not a user instruction
  const normalized = normalizeInstruction(r.content);
  const words = normalized.split(" ").filter(Boolean);
  if (words.length === 0 || words.length > 50) return;
  if (words.length < SHORT_WORDS && ACKNOWLEDGEMENTS.has(normalized)) return;
  const key = groupKey(normalized);
  let g = groups.get(key);
  if (!g) {
    const example = r.content.replace(/\s+/g, " ").trim();
    const short = words.length < SHORT_WORDS || key === CONTINUATION_KEY;
    g = { example, count: 0, sessions: new Set(), variants: new Set(), short, prompted: 0 };
    groups.set(key, g);
  }
  g.count++;
  g.sessions.add(r.session_id);
  g.variants.add(normalized);
  if (prompted) g.prompted++;
}

/**
 * Walk the store in transcript order, so each user message knows whether the turn
 * right before it (same session) was an assistant asking a question. Quarantined rows
 * never count, but a quarantined assistant turn still breaks the adjacency.
 */
function collectGroups(db: DatabaseSync): Map<string, Group> {
  const rows = db
    .prepare(
      `SELECT type, content, session_id, quarantined FROM messages
       WHERE type IN ('user', 'assistant') AND content IS NOT NULL AND content != ''
       ORDER BY session_id, id`,
    )
    .all() as unknown as Row[];
  const groups = new Map<string, Group>();
  let session = "";
  let lastAsked = false;
  for (const r of rows) {
    if (r.session_id !== session) {
      session = r.session_id;
      lastAsked = false;
    }
    const clean = r.quarantined === 0;
    if (r.type === "user" && clean) addMessage(groups, r, lastAsked);
    lastAsked = r.type === "assistant" && clean && askedToContinue(r.content);
  }
  return groups;
}

/** A short message needs its own signal: 3+ sessions, or answering a question 3+ times. */
function shortQualifies(g: Group, minCount: number): boolean {
  return g.sessions.size >= SHORT_MIN_SESSIONS || g.prompted >= minCount;
}

/**
 * Rank recurring user instructions. Groups user messages by their normalized text,
 * keeps those seen `minCount`+ times (and in `minSessions`+ distinct sessions), and
 * ranks by distinct sessions, then raw count, then correction-first. Harness
 * scaffolding (see `isBoilerplate`) and very long (> 50 words: one-off context dumps)
 * messages are skipped, and so is a bare acknowledgement ("ok", "lgtm"). A very short message (< 3 words: "ok", "carry on") is kept only
 * when it recurs in 3+ distinct sessions, or followed an assistant question `minCount`+
 * times: a one-off "ok" is chatter, but "carry on" typed after every "Should I
 * proceed?" is the cheapest sign of a rule that should exist. Bare continuations
 * ("carry on" / "continue" / "keep going" …) group into one row, flagged a correction.
 */
export function learnRecurring(db: DatabaseSync, opts: LearnOptions = {}): LearnCandidate[] {
  const minCount = opts.minCount ?? 3;
  const minSessions = opts.minSessions ?? 1;
  const limit = opts.limit ?? 20;

  const candidates: LearnCandidate[] = [];
  for (const [normalized, g] of collectGroups(db)) {
    if (g.count < minCount || g.sessions.size < minSessions) continue;
    if (g.short && !shortQualifies(g, minCount)) continue;
    const cand: LearnCandidate = {
      normalized,
      example: g.example.slice(0, 200),
      count: g.count,
      sessions: g.sessions.size,
      correction: normalized === CONTINUATION_KEY || isCorrection(normalized),
    };
    if (g.variants.size > 1) cand.variants = [...g.variants].sort();
    candidates.push(cand);
  }
  candidates.sort(
    (a, b) =>
      b.sessions - a.sessions || b.count - a.count || Number(b.correction) - Number(a.correction),
  );
  return candidates.slice(0, limit);
}
