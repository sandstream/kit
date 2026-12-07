import { expect, test } from "claude-code/testing";

import {
  advance,
  splitRows,
  collectGaps,
  readLogins,
  isSetupComplete,
  isStale,
  parseCheckText,
  parseStatusText,
  readActions,
  readStatus,
  summarizeCheck,
} from "../hooks/register";

const ran = (exitCode: number, stdout: string, stderr = "") => ({
  exitCode,
  stdout,
  stderr,
  isStdoutTruncated: false,
  isStderrTruncated: false,
});

const ESC = String.fromCharCode(27);
const c = (code: string, t: string) => `${ESC}[${code}m${t}${ESC}[0m`;

/** A report as kit prints it: colour codes included, even when piped. */
const REPORT = [
  "",
  c("1;36", "Checks"),
  `  ${c("36", "▶")} security scan`,
  `  ${c("32", "✓")} security scan  ${c("2", "15.9s")}`,
  "",
  c("1;36", "Security"),
  `  ${c("32", "✓")} npm audit              ${c("32", "pass")}  ${c("90", "no high/critical vulnerabilities")}  ${c("2", "[OWASP-A06]")}`,
  `  ${c("31", "✗")} trivy container scan   ${c("31", "fail")}  ${c("90", "scanner exited 1")}`,
  `  ${c("33", "!")} osv-scanner (deps)     ${c("33", "warn")}  ${c("90", "2 known vulnerabilities")}`,
  `  ${c("2", "−")} pip-audit              ${c("2", "skip")}  ${c("90", "no requirements.txt found")}`,
].join("\n");

test("parses report rows through colour codes", () => {
  expect(parseCheckText(REPORT).map((r) => [r.name, r.status])).toEqual([
    ["npm audit", "pass"],
    ["trivy container scan", "fail"],
    ["osv-scanner (deps)", "warn"],
    ["pip-audit", "skip"],
  ]);
});

test("a failed check names the failing checks and keeps every row", () => {
  const out = summarizeCheck(parseCheckText(REPORT), 5);
  expect(out.state).toBe("fail");
  if (out.state === "fail") {
    expect(out.failed).toEqual(["trivy container scan"]);
    expect(out.rows.length).toBe(4);
  }
});

test("a passing check counts its warnings", () => {
  const rows = parseCheckText(REPORT).filter((r) => r.status !== "fail");
  const out = summarizeCheck(rows, 7);
  expect(out.state).toBe("pass");
  if (out.state === "pass") expect(out.warns).toBe(1);
});

test("an unreadable report is an error, never a green pass", () => {
  expect(summarizeCheck(parseCheckText("Error: kit crashed\n"), 9)).toEqual({
    state: "error",
    at: 9,
    reason: "could not read the kit check report",
  });
});

test("progress follows the stage markers and keeps a short tail", () => {
  let p = { stage: "starting", done: [] as string[], tail: [] as string[] };
  for (const line of REPORT.split("\n").slice(0, 5)) p = advance(p, line);
  expect(p.stage).toBe("writing report");
  expect(p.done).toEqual(["security scan 15.9s"]);
  expect(p.tail).toEqual(["Checks", "▶ security scan", "✓ security scan  15.9s"]);
  for (let i = 0; i < 20; i++) p = advance(p, `line ${i}`);
  expect(p.tail.length).toBe(8);
});

test("a run that outlives the limit is stale, a fresh one is not", () => {
  const run = { state: "running" as const, startedAt: 0, stage: "s", done: [], tail: [] };
  expect(isStale(run, 60_000)).toBe(false);
  expect(isStale(run, 7 * 60_000)).toBe(true);
  expect(isStale({ state: "idle" }, 99 * 60_000)).toBe(false);
});

test("reads kit statusline --json when kit has it", async () => {
  const status = await readStatus(async () =>
    ran(0, JSON.stringify({ text: "kit:full 6/6 · actions:2", pal: 2, gaps: [] })),
  );
  expect(status).toEqual({ text: "kit:full 6/6 · actions:2", pal: 2, gaps: [] });
});

test("falls back to the text form on a kit without --json", async () => {
  const calls: string[][] = [];
  const status = await readStatus(async (argv) => {
    calls.push([...argv]);
    return argv.includes("--json")
      ? ran(1, "", "unknown flag for kit statusline: --json")
      : ran(0, "kit:full 6/6 · actions:3\n");
  });
  expect(status).toEqual({
    text: "kit:full 6/6 · actions:3",
    mode: "full",
    score: { done: 6, total: 6 },
  });
  expect(calls).toEqual([
    ["kit", "statusline", "--json"],
    ["kit", "statusline"],
  ]);
});

test("a missing kit is an error, not an empty status", async () => {
  await expect(
    readStatus(async () => ran(127, "", "kit: command not found\nmore")),
  ).rejects.toThrow("kit: command not found");
});

test("the text form yields score and next step on an older kit", () => {
  expect(parseStatusText("kit:full 1/6 · setup next:kit init · actions:2")).toEqual({
    text: "kit:full 1/6 · setup next:kit init · actions:2",
    mode: "full",
    score: { done: 1, total: 6 },
    next: "kit init",
  });
});

test("a full setup hides the score, an incomplete one shows it", () => {
  expect(isSetupComplete({ text: "", score: { done: 6, total: 6 } })).toBe(true);
  expect(isSetupComplete({ text: "", score: { done: 4, total: 6 } })).toBe(false);
  expect(isSetupComplete({ text: "" })).toBe(true);
  expect(isSetupComplete(null)).toBe(true);
});

test("reads open actions from kit memory pal list --json", async () => {
  const rows = [
    {
      id: "adv-1",
      status: "open",
      title: "catalog old",
      kind: "finding",
      detail: "d",
      scope: "/x",
    },
  ];
  const calls: string[][] = [];
  const got = await readActions(async (argv) => {
    calls.push([...argv]);
    return ran(0, JSON.stringify(rows));
  });
  expect(calls).toEqual([["kit", "memory", "pal", "list", "--json", "--limit", "50"]]);
  expect(got).toEqual([{ id: "adv-1", title: "catalog old", kind: "finding", detail: "d" }]);
});

test("a failing pal list is an error, not an empty list", async () => {
  await expect(readActions(async () => ran(1, "", "memory db locked"))).rejects.toThrow(
    "memory db locked",
  );
});

const TOOLS_REPORT = JSON.stringify({
  tools: [
    { name: "aqua:boyter/scc", auth: null },
    { name: "gh", auth: { command: "gh auth status", status: "authenticated", via: "service" } },
    { name: "op", auth: { command: "op whoami", status: "unauthenticated", via: "builtin" } },
  ],
});

test("logins: only tools with a probe that did not authenticate are reported", async () => {
  const calls: string[][] = [];
  const rows = await readLogins(async (argv) => {
    calls.push([...argv]);
    return ran(0, TOOLS_REPORT);
  });
  expect(calls).toEqual([["kit", "tools", "list", "--auth", "--json"]]);
  expect(rows).toEqual([{ tool: "op", status: "unauthenticated", command: "op whoami" }]);
});

test('a failing login check is an error, not "everyone is logged in"', async () => {
  await expect(readLogins(async () => ran(1, "", "kit: tools list failed"))).rejects.toThrow(
    "kit: tools list failed",
  );
});

test("gaps: setup gaps then logged-out tools; none when everything is set up", () => {
  const status = {
    text: "",
    score: { done: 4, total: 6 },
    gaps: [
      { key: "secrets", label: ".env.local", next: "kit secrets" },
      { key: "memory", label: "memory", next: "kit memory install" },
    ],
  };
  const logins = [{ tool: "op", status: "unauthenticated", command: "op whoami" }];
  expect(collectGaps(status, logins)).toEqual([
    { key: "setup-secrets", text: ".env.local not set up", hint: "kit secrets" },
    { key: "setup-memory", text: "memory not set up", hint: "kit memory install" },
    { key: "login-op", text: "op: not logged in", hint: "probe: op whoami" },
  ]);
  expect(collectGaps({ text: "", score: { done: 6, total: 6 } }, [])).toEqual([]);
  expect(collectGaps(null, null)).toEqual([]);
});

test("gaps on an older kit without the gap list still count what is missing", () => {
  expect(collectGaps({ text: "", score: { done: 5, total: 6 }, next: "kit init" }, null)).toEqual([
    { key: "setup", text: "setup incomplete (1 missing)", hint: "kit init" },
  ]);
});

test("rows split into what needs a look, what ran clean and what was skipped with why", () => {
  const { attention, ran, skipped } = splitRows(parseCheckText(REPORT));
  expect(attention.map((r) => r.name)).toEqual(["trivy container scan", "osv-scanner (deps)"]);
  expect(ran.map((r) => r.name)).toEqual(["npm audit"]);
  expect(skipped).toEqual([
    { name: "pip-audit", status: "skip", detail: "no requirements.txt found" },
  ]);
});
