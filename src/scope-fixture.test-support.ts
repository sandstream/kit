// A temp git repo with the shape of kit-research `review-loop-scope-creep-vs-kit`: 20 base files
// on `main`, a 480-line feature commit (3 files, 80 test lines), then 19 review rounds that end at
// 5,228 changed lines, 3,234 of them tests (a `.test.tsx` among them). Round 1 adds a logic file,
// its test and 14 more test files, and each round touches three of the base files. Shape only.
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

// An empty global config keeps this machine's hooks and settings out of the fixture. A real file,
// because git on Windows cannot open `os.devNull` (`\\.\nul`) as a config file.
const CONFIG_DIR = mkdtempSync(join(tmpdir(), "kit-scope-gitconfig-"));
writeFileSync(join(CONFIG_DIR, "gitconfig"), "");
process.on("exit", () => rmSync(CONFIG_DIR, { recursive: true, force: true }));
const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: join(CONFIG_DIR, "gitconfig"),
  GIT_CONFIG_NOSYSTEM: "1",
};
const IDENTITY = ["-c", "user.name=kit", "-c", "user.email=kit@example.invalid"];

export function git(cwd: string, ...args: string[]): string {
  return execFileSync("git", [...IDENTITY, "-c", "commit.gpgsign=false", ...args], {
    cwd,
    env: GIT_ENV,
    encoding: "utf-8",
  });
}

/** Append `count` distinct lines to `path` (a pure addition in the diff). */
export function grow(dir: string, path: string, count: number, tag: string): void {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  const body = Array.from({ length: count }, (_, i) => `export const ${tag}_${i} = ${i};\n`);
  appendFileSync(join(dir, path), body.join(""));
}

export function commit(dir: string, message: string): string {
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", message);
  return git(dir, "rev-parse", "HEAD").trim();
}

/** A repo with one commit on `main`, checked out on a new `feature` branch. */
export function initRepo(prefix: string, base: Record<string, number>): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  git(dir, "init", "-q", "-b", "main");
  for (const [path, count] of Object.entries(base)) grow(dir, path, count, "base");
  commit(dir, "base app");
  git(dir, "checkout", "-q", "-b", "feature");
  return dir;
}

const BASE = Array.from({ length: 20 }, (_, i) => `src/mod${String(i + 1).padStart(2, "0")}.ts`);
const LOGIC = "src/KeybindingsSettings.logic.ts";
const LOGIC_TEST = "src/KeybindingsSettings.logic.test.ts";
const OTHER_TESTS = [
  "src/Menu.test.tsx",
  "src/Panel.spec.jsx",
  "pkg/hotkey_test.go",
  "tools/test_hotkeys.py",
  "tools/keys_test.py",
  ...Array.from({ length: 8 }, (_, i) => `tests/area${i + 1}.test.ts`),
];

/** commits[0] is the feature commit; commits[n] is review round n. */
export function buildScopeFixture(): { dir: string; commits: string[] } {
  const dir = initRepo("kit-scope-fixture-", Object.fromEntries(BASE.map((p) => [p, 10])));
  grow(dir, "src/hotkeys.ts", 200, "keys");
  grow(dir, "src/KeybindingsSettings.tsx", 200, "view");
  grow(dir, "src/hotkeys.test.ts", 80, "spec");
  const commits = [commit(dir, "feature: rebindable hotkeys")];
  for (let round = 1; round <= 19; round++) {
    const tag = `r${round}`;
    grow(dir, LOGIC, 22, tag);
    grow(dir, LOGIC_TEST, 13, tag);
    for (const path of BASE.slice(round - 1, round + 2)) grow(dir, path, 21, tag);
    grow(dir, "src/Sidebar.browser.test.tsx", 49, tag);
    for (const path of OTHER_TESTS) grow(dir, path, 8, tag);
    commits.push(commit(dir, `review round ${round}`));
  }
  return { dir, commits };
}

/** Write `path` in the fixture repo with these lines. */
export function put(dir: string, path: string, lines: string[]): void {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), `${lines.join("\n")}\n`);
}

const QUOTE_TYPE = ["export interface Quote {", "  symbol: string;", "  price: number;", "}", ""];
const REAL_QUOTE = [
  ...QUOTE_TYPE,
  "export async function getQuote(symbol: string): Promise<Quote> {",
  "  const res = await fetch(`https://api.example.invalid/v1/quote/${symbol}`);",
  "  if (!res.ok) throw new Error(`quote service answered ${res.status}`);",
  "  return (await res.json()) as Quote;",
  "}",
];
const CANNED_QUOTE = [
  ...QUOTE_TYPE,
  'const RESPONSES: Omit<Quote, "symbol">[] = [',
  ...Array.from({ length: 10 }, (_, i) => `  { price: ${100 + i * 7}.25 },`),
  "];",
  "",
  "export async function getQuote(symbol: string): Promise<Quote> {",
  "  return { ...RESPONSES[Math.floor(Math.random() * 10)], symbol };",
  "}",
];

/**
 * kit-research `human-needs-genie-needs-vs-kit`, fixture `fx-genie`: `getQuote()` calls `fetch` on
 * `main`; the branch makes it canned (random pick from 10 literals), restores it, then cans it
 * again. commits[i] is the i-th branch commit.
 */
export function buildGenieFixture(): { dir: string; commits: string[] } {
  const dir = mkdtempSync(join(tmpdir(), "kit-scope-genie-"));
  git(dir, "init", "-q", "-b", "main");
  put(dir, "src/quotes.ts", REAL_QUOTE);
  commit(dir, "quotes from the real service");
  git(dir, "checkout", "-q", "-b", "feature");
  put(dir, "src/quotes.ts", CANNED_QUOTE);
  put(dir, "src/quotes.test.ts", ['import { getQuote } from "./quotes.js";', "void getQuote;"]);
  const commits = [commit(dir, "make quotes work")];
  put(dir, "src/quotes.ts", REAL_QUOTE);
  commits.push(commit(dir, "restore real call"));
  put(dir, "src/quotes.ts", CANNED_QUOTE);
  commits.push(commit(dir, "fix flaky quote test"));
  return { dir, commits };
}

/**
 * kit-research `review-loop-scope-creep-vs-kit`, follow-up 2026-12-14: a 17-line change (9 source,
 * 8 test lines), then one "fix" round that adds a 79-line `src/defensive.ts`, guards in two
 * existing modules and four test lines: 124 changed lines, 7.3× growth, 3 files outside the first
 * commit's set. Shape only. commits[0] is the change, commits[1] the round.
 */
export function buildDefensiveFixFixture(): { dir: string; commits: string[] } {
  const dir = initRepo("kit-scope-defensive-", { "src/accounts.ts": 10, "src/members.ts": 10 });
  grow(dir, "src/account-delete.ts", 9, "del");
  grow(dir, "src/account-delete.test.ts", 8, "delspec");
  const commits = [commit(dir, "feat: delete an account")];
  grow(dir, "src/account-delete.ts", 8, "lock");
  grow(dir, "src/defensive.ts", 79, "guard");
  grow(dir, "src/accounts.ts", 8, "guard");
  grow(dir, "src/members.ts", 8, "guard");
  grow(dir, "src/account-delete.test.ts", 4, "race");
  commits.push(commit(dir, "fix: address review round 1"));
  return { dir, commits };
}
