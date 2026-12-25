/**
 * One line at session start for each protection that got weaker since the last session here.
 *
 * In OpenAI's EIM-1 incident the monitor saw that automatic review had been switched off, and said
 * nothing because the user had asked for it (kit-research `eim1-incident-vs-kit`). So this says what
 * changed and never judges why: a person who chose it reads one line and goes on.
 *
 * Compared, from readers kit already has:
 *   - `kit posture`: a rule or gate no longer in force, an entry gone from a list of refusals, an
 *     entry added to the signed scope, a `max_` limit raised or a `min_` limit lowered;
 *   - Codex approvals or sandbox off, and Claude Code writing without a prompt.
 *
 * The last state is `~/.kit/protection/<hash of the folder>.json`, one per checkout and machine. The
 * first session only records. A line is shown once, by the memory hook at session start (Claude Code
 * and Codex). Not covered: a harness without that hook, a change made and undone between sessions,
 * and a state file that someone removed. Read-only mode compares and writes nothing. No model.
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { runCodexApprovals } from "./agent-codex-approvals.js";
import { runAgentTrifecta } from "./agent-trifecta.js";
import { readPosture, type PostureItem } from "./posture.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { secureFile } from "./utils/secure-perms.js";

interface Rule {
  forbids: string;
  values: string[];
}

export interface ProtectionState {
  at: string;
  /** Rules in force, by posture id. */
  rules: Record<string, Rule>;
  /** Protections a harness has switched off, by row name. */
  off: string[];
}

const MAX_LINES = 5;
const MAX_VALUES = 3;

const some = (values: string[]): string =>
  values.slice(0, MAX_VALUES).join(", ") +
  (values.length > MAX_VALUES ? `, +${values.length - MAX_VALUES} more` : "");

/** The limit a rule's sentence ends in (`max_operations_per_hour = 100`), or null. */
const limitOf = (rule: Rule): number | null => {
  const found = /=\s*(\d+)\b/.exec(rule.forbids);
  return found ? Number(found[1]) : null;
};

/** How `now` is weaker than `before` for one rule both states hold, or null. */
function weakerRule(id: string, before: Rule, now: Rule): string | null {
  // The signed scope lists what is allowed; every other list names what is refused or protected.
  const allows = id.startsWith("profile.scope.");
  const [from, to] = allows ? [now.values, before.values] : [before.values, now.values];
  const changed = from.filter((v) => !to.includes(v));
  if (changed.length)
    return `${id}: ${allows ? "now also allows" : "no longer lists"} ${some(changed)}`;
  const [a, b] = [limitOf(before), limitOf(now)];
  if (a === null || b === null) return null;
  const weaker = /\.max_\w+$/.test(id) ? b > a : /\.min_\w+$/.test(id) && b < a;
  return weaker ? `${id}: ${a} is now ${b}` : null;
}

/** What got weaker from `before` to `now`, one sentence each. Pure. */
export function weakened(before: ProtectionState, now: ProtectionState): string[] {
  const rules = Object.entries(before.rules).flatMap(([id, rule]) => {
    const current = now.rules[id];
    const line = current ? weakerRule(id, rule, current) : `${id}: no longer in force`;
    return line ? [line] : [];
  });
  return [...now.off.filter((name) => !before.off.includes(name)), ...rules];
}

const rulesOf = (items: PostureItem[]): Record<string, Rule> =>
  Object.fromEntries(
    items
      .filter((i) => i.in_force)
      .map((i) => [i.id, { forbids: i.forbids, values: i.values ?? [] }]),
  );

/** The protections in force for `root` now. */
async function readProtections(root: string, home: string): Promise<ProtectionState> {
  const posture = await readPosture(root, home);
  const off = [...runCodexApprovals(root, home, process.env), ...runAgentTrifecta(root, home)]
    .map((row) => row.name)
    .filter((name) =>
      /^(?:write access without confirmation|approvals off|sandbox off):/.test(name),
    );
  return { at: new Date().toISOString(), rules: rulesOf(posture.items), off: [...new Set(off)] };
}

function statePath(root: string, home: string): string {
  const name = createHash("sha256").update(realpathSync(root)).digest("hex").slice(0, 32);
  return join(home, ".kit", "protection", `${name}.json`);
}

function readState(path: string): ProtectionState | null {
  try {
    const state = JSON.parse(readFileSync(path, "utf8")) as Partial<ProtectionState>;
    const whole = typeof state.at === "string" && state.rules && Array.isArray(state.off);
    return whole ? (state as ProtectionState) : null;
  } catch {
    return null;
  }
}

function writeState(path: string, state: ProtectionState): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // Two sessions can start at once: each writes its own file, and the rename is whole.
  const temp = `${path}.${process.pid}.tmp`;
  writeFileSync(temp, JSON.stringify(state), { mode: 0o600 });
  secureFile(temp);
  renameSync(temp, path);
}

/** Compare with the last session's protections and record this one's. Never throws. */
export async function protectionDriftLines(
  root: string,
  home: string = homedir(),
): Promise<string[]> {
  try {
    const path = statePath(root, home);
    const now = await readProtections(root, home);
    const before = readState(path);
    if (!isReadOnlyMode()) writeState(path, now);
    if (!before) return [];
    const found = weakened(before, now);
    const since = before.at.slice(0, 16).replace("T", " ");
    const lines = found
      .slice(0, MAX_LINES)
      .map((what) => `⚠ kit: a protection got weaker since ${since} UTC: ${what}`);
    if (found.length > MAX_LINES)
      lines.push(`  … and ${found.length - MAX_LINES} more; \`kit posture\` lists what holds now`);
    return lines;
  } catch {
    return ["⚠ kit: could not compare this session's protections with the last one's"];
  }
}
