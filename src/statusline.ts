/**
 * Agent-agnostic status-line text. `kit statusline` prints ONE compact, fast,
 * read-only line — setup score for the active mode + an "update available" mark +
 * the open pending-action (PAL) count. Claude Code can show it visibly via
 * `statusLine`; shells can use it in PS1; Codex gets the same text injected as
 * SessionStart context because it does not expose the same visible statusLine hook.
 *
 * The formatter is pure (fixture-tested); the assembly (`buildStatuslineText`) does
 * only cheap, cached, never-blocking reads (no network on the hot path — see
 * readCachedUpdate). It lives here — not in cli.ts — so the memory SessionStart
 * hook can INJECT the line as context instead of a rules file asking the agent to
 * go run `kit statusline` itself (prose advises; the hook delivers).
 */
import { KIT_FEATURES } from "./kit-features.js";
import { vaultToolFor } from "./vault-tool.js";
import { existsSync, readFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { loadConfig, type kitConfig } from "./config.js";
import { resolveConfigPath } from "./cli-shared.js";
import { resolveMode, modeScore, type SubsystemStatus } from "./setup-modes.js";
import { readWatchCache, watchSegment } from "./watch.js";
import { countWaiting } from "./waiting.js";
import { readCachedUpdateSync, getKitVersionSync } from "./update-check.js";

export interface StatuslineParts {
  mode?: string;
  score?: { done: number; total: number };
  /** latest version string if a newer one is cached (null/undefined = up to date) */
  update?: string | null;
  /** open PAL ("blocked on you") count */
  pal?: number;
  /** agent sessions that wait for the person (`kit waiting`) */
  waiting?: number;
  /** ranked open security PRs from the daily watch cache, e.g. "sec-prs:2 critical #3 ci:failing" */
  secPrs?: string | null;
  /** The ONE next setup command when adoption is incomplete (e.g. "kit init").
   *  A bare "kit:full 1/6" is true but actionless — the score says something is
   *  missing without saying what to DO, which is how a new repo stays un-kitted. */
  next?: string;
}

/**
 * Render the compact line, e.g. `kit:full 6/6 · update:1.34.0 · actions:2` — or, in an
 * un-adopted repo, `kit:full 1/6 · setup next:kit init`. Segments are omitted when empty so
 * an up-to-date repo with no PAL items shows just the score (or nothing).
 * Keep segments label-first so status bars that render dot-separated chunks as
 * visual pills stay understandable without a legend.
 */
export function formatStatusline(p: StatuslineParts): string {
  const seg: string[] = [];
  if (p.score && p.score.total > 0) {
    seg.push(
      p.mode
        ? `kit:${p.mode} ${p.score.done}/${p.score.total}`
        : `kit ${p.score.done}/${p.score.total}`,
    );
  } else if (p.mode) {
    seg.push(`kit:${p.mode}`);
  }
  // The nudge rides the score segment: only when a score is showing AND incomplete.
  if (p.next && p.score && p.score.total > 0 && p.score.done < p.score.total) {
    seg.push(`setup next:${p.next}`);
  }
  if (p.update) seg.push(`update:${p.update}`);
  if (p.waiting) seg.push(`waiting:${p.waiting}`);
  if (typeof p.pal === "number" && p.pal > 0) seg.push(`actions:${p.pal}`);
  if (p.secPrs) seg.push(p.secPrs);
  return seg.join(" · ");
}

/** Cheap, read-only subsystem presence (file-existence only — no shell/network), for
 *  the statusline + `kit status` score. Safe to run on every prompt render. */
export function quickSubsystems(cwd: string): SubsystemStatus[] {
  const has = (p: string) => existsSync(resolve(cwd, p));
  const tomlHas = (needle: string) => {
    try {
      return readFileSync(resolve(cwd, ".kit.toml"), "utf-8").includes(needle);
    } catch {
      return false;
    }
  };
  // Default memory-db location (avoid importing the sqlite module on the hot path).
  const home = process.env.HOME ?? process.env.USERPROFILE ?? "";
  const memoryOk = home ? existsSync(join(home, ".kit", "memory.db")) : false;
  return [
    { key: "config", label: ".kit.toml", ok: has(".kit.toml"), next: "kit init" },
    { key: "tools", label: "tools locked", ok: has(".kit/cli-lock.json"), next: "kit install" },
    {
      key: "secrets",
      label: ".env.local",
      ok: has(".env.local"),
      // `kit secrets` has nothing to resolve without a [secrets] section, so naming it
      // would loop: the score never rises and the hint never changes.
      next: tomlHas("[secrets") ? "kit secrets" : "add [secrets] to .kit.toml",
    },
    {
      key: "hooks",
      label: "git hooks",
      ok: has(".githooks/pre-commit") || has(".git/hooks/pre-commit"),
      next: "kit hooks install",
    },
    {
      key: "agent-config",
      label: "agent config",
      ok: ["CLAUDE.md", "AGENTS.md", ".cursorrules", ".clinerules", "GEMINI.md"].some(has),
      next: "kit agent-config",
    },
    { key: "memory", label: "memory", ok: memoryOk, next: "kit memory install" },
    {
      key: "posture",
      label: "[air_gap]",
      ok: tomlHas("[air_gap]"),
      next: "kit setup --mode airgap",
    },
  ];
}

/** Open-PAL ("blocked on you") count — cheap, 0 on any error. Memory modules are
 *  dynamically imported so the sqlite dependency stays off other commands' startup.
 *  Scoped to the CURRENT project (same definition as `kit memory pal list`) so the
 *  statusline action count and the list can never disagree — an unscoped count once
 *  showed 156 actions (mostly dead temp-dir scopes) while the list correctly showed 0. */
async function quickPalCount(cwd?: string): Promise<number> {
  try {
    const { existsSync } = await import("node:fs");
    const { getMemoryDbPath, openMemoryDbReadOnly } = await import("./memory/db.js");
    const { palList } = await import("./memory/pal.js");
    const { getCurrentProjectRoot } = await import("./memory/project.js");
    if (!existsSync(getMemoryDbPath())) return 0;
    const db = openMemoryDbReadOnly();
    try {
      return palList(db, { scope: getCurrentProjectRoot(cwd), readOnly: true }).length;
    } finally {
      db.close();
    }
  } catch {
    return 0;
  }
}

/** The statusline as data: the parts, the setup gaps behind the score, and the
 *  exact line `kit statusline` prints. `kit statusline --json` emits this so a UI
 *  (a Claude Code mod, a shell prompt) renders kit's own facts instead of parsing text. */
export interface StatuslineData extends StatuslineParts {
  text: string;
  gaps: { key: string; label: string; next?: string }[];
  /** What this kit can do; a UI offers only these (see `kit-features.ts`). */
  features: string[];
  /** The secrets vault the project chose and the CLI behind it; null without a .kit.toml. */
  vault: { store: string | null; tool: string | null } | null;
}

/**
 * Assemble the statusline for `cwd`. Shared by `kit statusline` (text or `--json`)
 * and the memory SessionStart hook (injects the text as context) so the surfaces
 * can never drift. Never throws; every input degrades to an omitted segment.
 */
export async function buildStatuslineParts(
  opts: { cwd?: string; modeFlag?: string } = {},
): Promise<StatuslineData> {
  const cwd = opts.cwd ?? process.cwd();
  let config: kitConfig = {} as kitConfig;
  let hasConfig = false;
  try {
    config = await loadConfig(resolveConfigPath());
    hasConfig = true;
  } catch {
    /* no/invalid .kit.toml — statusline still works (mode=full default) */
  }
  const { profile } = resolveMode(opts.modeFlag, config.setup?.mode);
  const { done, total, gaps } = modeScore(profile, quickSubsystems(cwd));
  const update = readCachedUpdateSync(getKitVersionSync());
  const parts: StatuslineParts = {
    mode: profile.mode,
    score: { done, total },
    update: update?.latest ?? null,
    pal: await quickPalCount(cwd),
    waiting: countWaiting(),
    secPrs: watchSegment(readWatchCache(cwd), Date.now()),
    // First gap in subsystem order = the natural next step (config → "kit init"
    // first, so a repo with no .kit.toml is told how to START, not just scored).
    next: gaps[0]?.next,
  };
  return {
    ...parts,
    text: formatStatusline(parts),
    gaps: gaps.map(({ key, label, next }) => ({ key, label, next })),
    features: [...KIT_FEATURES],
    vault: hasConfig
      ? { store: config.secrets?.store ?? null, tool: vaultToolFor(config.secrets?.store) }
      : null,
  };
}

/** The statusline text alone; see `buildStatuslineParts`. */
export async function buildStatuslineText(
  opts: { cwd?: string; modeFlag?: string } = {},
): Promise<string> {
  return (await buildStatuslineParts(opts)).text;
}
