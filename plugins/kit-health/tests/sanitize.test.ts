import { expect, test } from "claude-code/testing";

import {
  advance,
  clean,
  oneLine,
  parseCheckText,
  parseStatusText,
  readActions,
  readLogins,
  readStatus,
  type Runner,
} from "../hooks/register";

const ESC = "\u001b";
const BEL = "\u0007";

// Every control sequence a repository could put in a name, a title or a message that kit prints.
const ATTACKS: [string, string][] = [
  ["colour", `${ESC}[31mred${ESC}[0m`],
  ["clear screen", `${ESC}[2Jclear`],
  ["cursor move", `${ESC}[10;20Hmoved`],
  ["window title (OSC, BEL)", `${ESC}]0;owned${BEL}title`],
  ["window title (OSC, ST)", `${ESC}]2;owned${ESC}\\title`],
  ["hyperlink (OSC 8)", `${ESC}]8;;https://evil.test${BEL}link${ESC}]8;;${BEL}`],
  ["device control (DCS)", `${ESC}Pq#0;2;0;0;0${ESC}\\sixel`],
  ["application command (APC)", `${ESC}_Gf=24${ESC}\\apc`],
  ["two-character escape", `${ESC}cresetbyterm`],
  ["8-bit CSI", "\u009b2Jeight-bit"],
  ["bell and backspace", `${BEL}ding\u0008\u0008\u0008\u0008`],
  ["unterminated OSC", `${ESC}]0;never ends`],
];

test("clean removes every escape sequence and control character, whatever form it takes", () => {
  for (const [name, text] of ATTACKS) {
    const out = clean(`before ${text} after`);
    expect(out.includes(ESC), name).toBe(false);
    expect(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(out), name).toBe(false);
    expect(out.startsWith("before"), name).toBe(true);
  }
});

test("clean keeps ordinary text, symbols and non-ASCII letters", () => {
  const text = "✓ runtime: node  warn  Node.js 22.23.4: åäö ü — ok → next";
  expect(clean(text)).toBe(text);
});

test("oneLine also folds line breaks, so a value cannot forge a second row", () => {
  const out = oneLine(`real row\n  ✓ forged  pass  all good\r\nmore`);
  expect(out.includes("\n")).toBe(false);
  expect(out.includes("\r")).toBe(false);
  expect(out).toBe("real row ✓ forged pass all good more");
});

test("a check report row with an escape in it is read clean", () => {
  const rows = parseCheckText(`  ✗ ${ESC}]0;owned${BEL}secrets scan  fail  leaked ${ESC}[2J key\n`);
  expect(rows.length).toBe(1);
  expect(rows[0]!.name).toBe("secrets scan");
  expect(rows[0]!.detail).toBe("leaked  key");
});

test("progress lines are cleaned before they are kept", () => {
  const p = advance({ stage: "x", done: [], tail: [] }, `  ▶ ${ESC}[2Jscanning${BEL}`);
  expect(p.stage.includes(ESC)).toBe(false);
  expect(p.tail.every((l) => !l.includes(ESC) && !l.includes(BEL))).toBe(true);
});

const ran = (stdout: string, exitCode = 0) => ({ exitCode, stdout, stderr: "", timedOut: false });
const runner =
  (stdout: string): Runner =>
  async () =>
    ran(stdout) as never;

test("open actions are cleaned, one line each", async () => {
  const rows = await readActions(
    runner(
      JSON.stringify([
        {
          id: "p1",
          title: `fix ${ESC}]0;x${BEL}this\nand ${ESC}[2Jthat`,
          kind: "finding",
          detail: `d${ESC}[31m`,
        },
      ]),
    ),
  );
  expect(rows[0]!.title).toBe("fix this and that");
  expect(rows[0]!.detail).toBe("d");
});

test("login rows are cleaned", async () => {
  const rows = await readLogins(
    runner(
      JSON.stringify({
        tools: [
          {
            name: `vercel${ESC}[2J`,
            auth: { status: "unauth\u009b", command: `vercel whoami${BEL}` },
          },
        ],
      }),
    ),
  );
  expect(rows[0]).toEqual({ tool: "vercel", status: "unauth", command: "vercel whoami" });
});

test("the status from kit is cleaned in both forms", async () => {
  const json = await readStatus(
    runner(
      JSON.stringify({
        text: `kit:full 6/6 ${ESC}[2J`,
        mode: "full",
        score: { done: 6, total: 6 },
        next: `run ${ESC}]0;x${BEL}kit fix`,
        update: `7.1.0${ESC}[0m`,
        gaps: [{ key: "hooks", label: `hooks${ESC}[2J`, next: `kit hooks${BEL}` }],
      }),
    ),
  );
  expect(json.text).toBe("kit:full 6/6 ");
  expect(json.next).toBe("run kit fix");
  expect(json.update).toBe("7.1.0");
  expect(json.gaps?.[0]).toEqual({ key: "hooks", label: "hooks", next: "kit hooks" });
  const text = parseStatusText(`kit:full 5/6 ${ESC}[2J · setup next:${ESC}]0;x${BEL}kit init`);
  expect(text.text.includes(ESC)).toBe(false);
  expect(text.next).toBe("kit init");
});
