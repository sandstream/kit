import { expect, mock, test } from "claude-code/testing";

const BAND = {
  plugin: "kit-health",
  component: "AbovePrompt",
  props: {
    hasSurvey: false,
    isCollapsed: false,
    isWorking: false,
    maxRows: 30,
    bodyColumns: 100,
    scroll: { offset: 0, bodyRows: 30 },
    view: {},
  },
} as const;

const STATUS = {
  text: "kit:full 5/6",
  mode: "full",
  score: { done: 5, total: 6 },
  next: "kit hooks",
  gaps: [{ key: "hooks", label: "hooks", next: "kit hooks add" }],
  features: ["image-scan", "upstream"],
};
const ACTIONS = [{ id: "p1", title: "a finding to look at", kind: "finding" }];
const UPSTREAM = {
  ok: true,
  status: "ok",
  rows: [
    {
      label: "Convex",
      package: "convex",
      installed: "1.45.0",
      latest: "1.48.0",
      bump: "minor",
      verdict: "upgrade available",
    },
  ],
  runtimes: [],
};
const SCAN = {
  runs: [{ id: "trivy:image:alpine:3.12", status: "ran", findings: 1 }],
  findings: [
    { name: "Trivy: CVE-2022-37434", severity: "critical", scanners: ["trivy:image:alpine:3.12"] },
  ],
};
const REPORT =
  [
    "  ▶ security scan",
    "  ✓ runtime: node       pass  Node.js 22.23.4 is the newest release",
    "  ⚠ .env gitignored     warn  could not be verified",
    "  ⚠ osv-scanner (deps)  warn  6 known dependency vulnerability(ies) -run: osv-scanner -r .",
  ].join("\n") + "\n";

const ANSWERS: Record<string, { stdout: string; exitCode?: number }> = {
  "kit statusline --json": { stdout: JSON.stringify(STATUS) },
  "kit memory pal list --json --limit 50": { stdout: JSON.stringify(ACTIONS) },
  "kit tools list --auth --json": { stdout: JSON.stringify({ tools: [] }) },
  "kit upstream check --json": { stdout: JSON.stringify(UPSTREAM) },
  "kit scan --json": { stdout: JSON.stringify(SCAN), exitCode: 1 },
};

/** A started session with kit answered from ANSWERS and a clock the test moves. */
type TestBody = Extract<Parameters<typeof test>[1], (...args: never[]) => unknown>;

async function started($: Parameters<TestBody>[0], on: Parameters<TestBody>[1]) {
  const clock = mock.clock(on);
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const a = ANSWERS[e.argv.join(" ")];
    return {
      value: {
        exitCode: a?.exitCode ?? (a ? 0 : 127),
        stdout: a?.stdout ?? "",
        stderr: a ? "" : "not found",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("process.spawn", async function* () {
    yield { stream: "stdout" as const, text: REPORT };
    return { value: { code: 0, signal: null } };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  return clock;
}

const SURFACES = ["terminal", "desktop"] as const;

test("the actions button folds the list out and in", async ($, on) => {
  await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    expect(await ui.find({ key: "done-p1" })).toBeUndefined();
    await ui.press({ key: "actions" });
    expect(await ui.find({ key: "done-p1" })).toBeDefined();
    await ui.press({ key: "actions" });
    expect(await ui.find({ key: "done-p1" })).toBeUndefined();
    await ui.unmount();
  }
});

test("opening one fold-out closes the one that was open", async ($, on) => {
  const clock = await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    await ui.press({ key: "recheck" });
    await clock.settle();
    await ui.press({ key: "actions" });
    expect(await ui.find({ key: "done-p1" })).toBeDefined();
    await ui.press({ key: "gaps" });
    expect(await ui.find({ type: "Text", text: /hooks not set up/ })).toBeDefined();
    expect(await ui.find({ key: "done-p1" })).toBeUndefined();
    await ui.press({ key: "security" });
    expect(await ui.find({ type: "Text", text: /last run/ })).toBeDefined();
    expect(await ui.find({ type: "Text", text: /hooks not set up/ })).toBeUndefined();
    await ui.press({ key: "security" });
    await ui.unmount();
  }
});

test("the gaps button folds the setup gaps out and in", async ($, on) => {
  await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    expect(await ui.find({ type: "Text", text: /hooks not set up/ })).toBeUndefined();
    await ui.press({ key: "gaps" });
    expect(await ui.find({ type: "Text", text: /hooks not set up/ })).toBeDefined();
    await ui.press({ key: "gaps" });
    expect(await ui.find({ type: "Text", text: /hooks not set up/ })).toBeUndefined();
    await ui.unmount();
  }
});

test("the security button folds the last run out and in, and Check starts one", async ($, on) => {
  const clock = await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    await ui.press({ key: "recheck" });
    await clock.settle();
    expect(await ui.find({ key: "security" })).toBeDefined();
    expect(await ui.find({ type: "Text", text: /last run/ })).toBeUndefined();
    await ui.press({ key: "security" });
    expect(await ui.find({ type: "Text", text: /last run/ })).toBeDefined();
    expect(await ui.find({ type: "Text", text: /\.env gitignored/ })).toBeDefined();
    await ui.press({ key: "security" });
    expect(await ui.find({ type: "Text", text: /last run/ })).toBeUndefined();
    await ui.unmount();
  }
});

test("a recommended command is a Run button on its row, and it runs exactly that command", async ($, on) => {
  const clock = mock.clock(on);
  const ran: string[] = [];
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const key = e.argv.join(" ");
    if (key === "osv-scanner -r .") {
      ran.push(key);
      return {
        value: {
          exitCode: 1,
          stdout: "Total 6 packages affected by 11 known vulnerabilities\n",
          stderr: "",
          isStdoutTruncated: false,
          isStderrTruncated: false,
        },
      };
    }
    const a = ANSWERS[key];
    return {
      value: {
        exitCode: a ? (a.exitCode ?? 0) : 127,
        stdout: a?.stdout ?? "",
        stderr: "",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("process.spawn", async function* () {
    yield { stream: "stdout" as const, text: REPORT };
    return { value: { code: 0, signal: null } };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    await ui.press({ key: "recheck" });
    await clock.settle();
    await ui.press({ key: "security" });
    expect(await ui.find({ key: "run-osv-scanner (deps)" })).toBeDefined();
    expect(await ui.find({ key: "run-.env gitignored" })).toBeUndefined();
    await ui.press({ key: "run-osv-scanner (deps)" });
    await clock.settle();
    expect(await ui.find({ type: "Text", text: /osv-scanner -r \./ })).toBeDefined();
    expect(await ui.find({ type: "Text", text: /exit 1/ })).toBeDefined();
    await ui.press({ key: "dismiss-run" });
    expect(await ui.find({ type: "Text", text: /exit 1/ })).toBeUndefined();
    await ui.press({ key: "security" });
    await ui.unmount();
  }
  expect(ran).toEqual(["osv-scanner -r .", "osv-scanner -r ."]);
});

test("a setup gap that names a kit command gets a Run button, and an action with a command too", async ($, on) => {
  const seen: string[] = [];
  const clock = mock.clock(on);
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const key = e.argv.join(" ");
    seen.push(key);
    const withCmd = JSON.stringify([
      {
        id: "p9",
        title: "osv-scanner (deps): warn",
        kind: "finding",
        detail: "6 known -run: kit check --category deps",
      },
    ]);
    const out = key === "kit memory pal list --json --limit 50" ? withCmd : ANSWERS[key]?.stdout;
    return {
      value: {
        exitCode: out === undefined ? 127 : 0,
        stdout: out ?? "",
        stderr: "",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  const ui = await $.ui.mount({ ...BAND, surface: "terminal" });
  await ui.press({ key: "gaps" });
  await ui.press({ key: "run-gap-setup-hooks" });
  await clock.settle();
  expect(seen).toContain("kit hooks add");
  await ui.press({ key: "gaps" });
  await ui.press({ key: "actions" });
  expect(await ui.find({ key: "run-p9" })).toBeDefined();
  await ui.press({ key: "run-p9" });
  await clock.settle();
  expect(seen).toContain("kit check --category deps");
  await ui.unmount();
});

test("the upstream button folds the lines out and in, and shows how far behind", async ($, on) => {
  await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    expect(await ui.find({ type: "Text", text: /1\.45\.0 → 1\.48\.0/ })).toBeUndefined();
    await ui.press({ key: "upstream" });
    expect(await ui.find({ type: "Text", text: /1\.45\.0 → 1\.48\.0/ })).toBeDefined();
    await ui.press({ key: "upstream" });
    expect(await ui.find({ type: "Text", text: /1\.45\.0 → 1\.48\.0/ })).toBeUndefined();
    await ui.unmount();
  }
});

test("Scan images runs kit scan, and the images button folds the findings out and in", async ($, on) => {
  const clock = await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    await ui.press({ key: "scan-images" });
    await clock.settle();
    expect(await ui.find({ type: "Text", text: /CVE-2022-37434/ })).toBeUndefined();
    await ui.press({ key: "images" });
    expect(await ui.find({ type: "Text", text: /CVE-2022-37434/ })).toBeDefined();
    await ui.press({ key: "images" });
    expect(await ui.find({ type: "Text", text: /CVE-2022-37434/ })).toBeUndefined();
    await ui.unmount();
  }
});

test("on a kit without kit upstream the band says so and nothing else breaks", async ($, on) => {
  const clock = mock.clock(on);
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const key = e.argv.join(" ");
    if (key === "kit upstream check --json") {
      return {
        value: {
          exitCode: 1,
          stdout: "",
          stderr: "error: unknown command 'upstream'",
          isStdoutTruncated: false,
          isStderrTruncated: false,
        },
      };
    }
    const a = ANSWERS[key];
    return {
      value: {
        exitCode: a ? 0 : 127,
        stdout: a?.stdout ?? "",
        stderr: "",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  const ui = await $.ui.mount({ ...BAND, surface: "terminal" });
  expect(await ui.find({ type: "Text", text: /has no .kit upstream./ })).toBeUndefined();
  await ui.press({ key: "notes" });
  expect(await ui.find({ type: "Text", text: /has no .kit upstream./ })).toBeDefined();
  expect(await ui.find({ key: "actions" })).toBeDefined();
  await ui.unmount();
});

test("a kit that does not list a feature is never asked for it and never offers it", async ($, on) => {
  const clock = mock.clock(on);
  const seen: string[] = [];
  const { features: _omitted, ...OLD_STATUS } = STATUS;
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const key = e.argv.join(" ");
    seen.push(key);
    const out = key === "kit statusline --json" ? JSON.stringify(OLD_STATUS) : ANSWERS[key]?.stdout;
    return {
      value: {
        exitCode: out === undefined ? 127 : 0,
        stdout: out ?? "",
        stderr: "",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    expect(await ui.find({ key: "scan-images" })).toBeUndefined();
    expect(await ui.find({ key: "upstream" })).toBeUndefined();
    expect(await ui.find({ key: "recheck" })).toBeDefined();
    await ui.press({ key: "notes" });
    expect(await ui.find({ type: "Text", text: /has no .kit upstream./ })).toBeDefined();
    await ui.press({ key: "notes" });
    await ui.unmount();
  }
  expect(seen).not.toContain("kit upstream check --json");
  expect(seen).not.toContain("kit scan --json");
});

test("the gaps button carries the setup score, so the status line is not needed for it", async ($, on) => {
  await started($, on);
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...BAND, surface });
    expect(await ui.find({ type: "Button", text: /1 gap · 5\/6/ })).toBeDefined();
    await ui.unmount();
  }
});

test("an action list too long to read keeps the band, and the chip counts from the statusline", async ($, on) => {
  // 23 000 open items printed 8.6 MB; process.run cut it off mid-string and JSON.parse threw
  // "Unterminated string", which replaced the whole band with that one line.
  const clock = mock.clock(on);
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const key = e.argv.join(" ");
    if (key === "kit statusline --json")
      return {
        value: {
          exitCode: 0,
          stdout: JSON.stringify({ ...STATUS, pal: 22963 }),
          stderr: "",
          isStdoutTruncated: false,
          isStderrTruncated: false,
        },
      };
    if (key === "kit memory pal list --json --limit 50")
      return {
        value: {
          exitCode: 0,
          stdout: '[{"id":"p1","title":"cut off he',
          stderr: "",
          isStdoutTruncated: true,
          isStderrTruncated: false,
        },
      };
    const a = ANSWERS[key];
    return {
      value: {
        exitCode: a?.exitCode ?? (a ? 0 : 127),
        stdout: a?.stdout ?? "",
        stderr: "",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  const ui = await $.ui.mount({ ...BAND, surface: "terminal" });
  expect(await ui.find({ type: "Text", text: /Unterminated|JSON/ })).toBeUndefined();
  expect(await ui.find({ key: "recheck" })).toBeDefined();
  expect(await ui.find({ key: "gaps" })).toBeDefined();
  const chip = await ui.find({ key: "actions" });
  expect(chip?.props.label).toMatch(/22963 actions/);
  await ui.press({ key: "actions" });
  expect(await ui.find({ type: "Text", text: /kit memory pal list/ })).toBeDefined();
  await ui.unmount();
});

test("a full page of actions counts from the statusline, a short page from the list", async ($, on) => {
  // kit prints only the first 50 items by priority, so 50 rows mean kit held items back.
  const page = Array.from({ length: 50 }, (_, i) => ({
    id: `p${i}`,
    title: `item ${i}`,
    kind: "finding",
  }));
  const clock = mock.clock(on);
  on("process.run", (_$: unknown, e: { argv: readonly string[] }) => {
    const key = e.argv.join(" ");
    const out =
      key === "kit statusline --json"
        ? JSON.stringify({ ...STATUS, pal: 23001 })
        : key === "kit memory pal list --json --limit 50"
          ? JSON.stringify(page)
          : (ANSWERS[key]?.stdout ?? "");
    return {
      value: {
        exitCode: ANSWERS[key]?.exitCode ?? 0,
        stdout: out,
        stderr: "",
        isStdoutTruncated: false,
        isStderrTruncated: false,
      },
    };
  });
  on("session.start", (_: unknown, e: { cwd: string }) => ({ cwd: e.cwd }));
  await $.session.start({ cwd: "/", surface: "terminal", isInteractive: true });
  await clock.settle();
  const ui = await $.ui.mount({ ...BAND, surface: "terminal" });
  expect((await ui.find({ key: "actions" }))?.props.label).toMatch(/23001 actions/);
  await ui.unmount();
});

test("a short page of actions counts the rows themselves", async ($, on) => {
  await started($, on);
  const ui = await $.ui.mount({ ...BAND, surface: "terminal" });
  expect((await ui.find({ key: "actions" }))?.props.label).toMatch(/1 action$/);
  await ui.unmount();
});
