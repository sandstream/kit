import { expect, test } from "claude-code/testing";

import {
  readImages,
  readUpstream,
  summarizeImages,
  summarizeUpstream,
  type Runner,
} from "../hooks/register";

const ESC = "\u001b";
const BEL = "\u0007";

// Real output of `kit upstream check --json` and `kit scan --json` (one service, one image).
const UPSTREAM = {
  ok: true,
  status: "ok",
  rows: [
    {
      id: "convex",
      label: "Convex",
      package: "convex",
      manifest: "package.json",
      installed: "1.45.0",
      installedSource: "bun.lock",
      range: "^1.45.0",
      latest: "1.48.0",
      bump: "minor",
      verdict: "upgrade available",
      notes: [],
      notesAvailable: false,
    },
  ],
  runtimes: [],
  skippedInputs: [],
};
const SCAN = {
  runs: [
    { id: "trivy", status: "ran", findings: 0 },
    { id: "trivy:image:alpine:3.12", status: "ran", findings: 1 },
  ],
  findings: [
    {
      category: "exposure",
      name: "Trivy: CVE-2022-37434",
      status: "fail",
      detail:
        "Package: zlib\nInstalled Version: 1.2.12-r0\nVulnerability CVE-2022-37434\nSeverity: CRITICAL\nFixed Version: 1.2.12-r2\nLink: [CVE-2022-37434](https://avd.aquasec.com/nvd/cve-2022-37434) (library/alpine:1)",
      severity: "critical",
      scanners: ["trivy:image:alpine:3.12"],
    },
  ],
  suppressed: 0,
  ok: false,
  scannerGate: { ok: true, failures: [], warnings: [] },
  strict: false,
};

const ran = (stdout: string, exitCode = 0, stderr = "") => ({ exitCode, stdout, stderr });
const runner =
  (answer: ReturnType<typeof ran>, seen: string[][] = []): Runner =>
  async (argv) => {
    seen.push([...argv]);
    return { ...answer, isStdoutTruncated: false, isStderrTruncated: false } as never;
  };

test("a service that is behind is one line, with how far and what to do", () => {
  const s = summarizeUpstream(UPSTREAM, 1000);
  if (s.state !== "ok") throw new Error("expected ok");
  expect(s.lines.length).toBe(1);
  expect(s.lines[0]!.text).toBe("Convex convex: 1.45.0 → 1.48.0 (minor), upgrade available");
  expect(s.lines[0]!.level).toBe("warn");
});

test("a security release or an end-of-life runtime is a failure line, with its evidence", () => {
  const s = summarizeUpstream(
    {
      status: "ok",
      rows: [],
      runtimes: [
        {
          label: "Node.js",
          installed: "24.13.1",
          latest: "24.22.1",
          verdict: "security release available",
          evidence: ["v24.22.1: (CVE-2026-111497) brotli"],
        },
        {
          label: "Node.js",
          installed: "25.8.0",
          latest: null,
          verdict: "end of life",
          evidence: ["the Node.js 25 line reached end of life on 2026-06-01"],
        },
        { label: "PHP", installed: "8.5.12", latest: "8.5.12", verdict: "current", evidence: [] },
      ],
    },
    1,
  );
  if (s.state !== "ok") throw new Error("expected ok");
  expect(s.lines.map((l) => l.level)).toEqual(["fail", "fail"]);
  expect(s.lines[0]!.text.includes("CVE-2026-111497")).toBe(true);
  expect(s.lines[1]!.text.includes("end of life")).toBe(true);
  expect(s.current).toBe(1);
});

test("a major and a deprecation are failures, a plain upgrade is a warning, unknown is a warning", () => {
  const row = (verdict: string) => ({
    label: "X",
    package: "x",
    installed: "1.0.0",
    latest: "2.0.0",
    bump: "major",
    verdict,
  });
  const levels = (verdicts: string[]) => {
    const s = summarizeUpstream({ status: "ok", rows: verdicts.map(row), runtimes: [] }, 1);
    if (s.state !== "ok") throw new Error("expected ok");
    return s.lines.map((l) => l.level);
  };
  expect(levels(["major, read notes", "upgrade recommended (deprecation)"])).toEqual([
    "fail",
    "fail",
  ]);
  expect(levels(["upgrade available", "upgrade available, read notes", "unknown"])).toEqual([
    "warn",
    "warn",
    "warn",
  ]);
});

test("a skipped lookup says why and is never shown as current", () => {
  const s = summarizeUpstream(
    {
      status: "skipped",
      reason: "air gap",
      rows: [{ label: "X", verdict: "skipped" }],
      runtimes: [],
    },
    1,
  );
  expect(s).toEqual({ state: "skipped", reason: "air gap" });
});

test("every string of the report is cleaned", () => {
  const s = summarizeUpstream(
    {
      status: "ok",
      rows: [
        {
          label: `Ev${ESC}]0;x${BEL}il`,
          package: `p${ESC}[2J`,
          installed: "1.0.0",
          latest: "1.1.0",
          bump: "minor",
          verdict: `upgrade available${ESC}[31m`,
        },
      ],
      runtimes: [],
    },
    1,
  );
  if (s.state !== "ok") throw new Error("expected ok");
  expect(s.lines[0]!.text.includes(ESC) || s.lines[0]!.text.includes(BEL)).toBe(false);
});

test("a report that is not an object is an error", () => {
  expect(() => summarizeUpstream("nope", 1)).toThrow();
  expect(() => summarizeUpstream({ status: "ok" }, 1)).toThrow();
});

test("readUpstream runs kit upstream check --json and nothing that could fail the run", async () => {
  const seen: string[][] = [];
  const s = await readUpstream(runner(ran(JSON.stringify(UPSTREAM)), seen), 5);
  expect(seen).toEqual([["kit", "upstream", "check", "--json"]]);
  expect(s.state).toBe("ok");
});

test("an older kit without the command is reported as such, not as an error", async () => {
  const s = await readUpstream(runner(ran("", 1, "error: unknown command 'upstream'")), 5);
  expect(s.state).toBe("unavailable");
});

test("any other failure or unreadable output is an error with a reason", async () => {
  const a = await readUpstream(runner(ran("", 2, "boom")), 5).catch((e) => e);
  expect(String(a.message ?? a)).toMatch(/boom/);
  const b = await readUpstream(runner(ran("not json")), 5).catch((e) => e);
  expect(String(b.message ?? b)).toMatch(/upstream/);
});

test("image scan: a finding names its severity and the image it is in", () => {
  const s = summarizeImages(SCAN, 7);
  if (s.state !== "done") throw new Error("expected done");
  expect(s.runs).toEqual([{ image: "alpine:3.12", status: "ran", findings: 1 }]);
  expect(s.findings.length).toBe(1);
  expect(s.findings[0]).toEqual({
    name: "Trivy: CVE-2022-37434",
    severity: "critical",
    images: ["alpine:3.12"],
  });
});

test("image scan: findings from the repository scan are not image findings", () => {
  const s = summarizeImages(
    {
      runs: [
        { id: "trivy", status: "ran", findings: 1 },
        { id: "trivy:image:a:1", status: "ran", findings: 0 },
      ],
      findings: [{ name: "npm audit: x", severity: "high", scanners: ["osv-scanner"] }],
    },
    1,
  );
  if (s.state !== "done") throw new Error("expected done");
  expect(s.findings).toEqual([]);
});

test("image scan: no image run means no image is configured, which is said and not shown as clean", () => {
  expect(
    summarizeImages({ runs: [{ id: "trivy", status: "ran", findings: 0 }], findings: [] }, 1),
  ).toEqual({ state: "none" });
});

test("image scan: an image run that did not run is shown as not run", () => {
  const s = summarizeImages(
    { runs: [{ id: "trivy:image:a:1", status: "error", findings: 0 }], findings: [] },
    1,
  );
  if (s.state !== "done") throw new Error("expected done");
  expect(s.runs[0]!.status).toBe("error");
});

test("readImages runs kit scan --json, and a vulnerable image (exit 1) is still read", async () => {
  const seen: string[][] = [];
  const s = await readImages(runner(ran(JSON.stringify(SCAN), 1), seen), 9);
  expect(seen).toEqual([["kit", "scan", "--json"]]);
  expect(s.state).toBe("done");
});

test("readImages: output that is not a scan report is an error with the reason", async () => {
  const e = await readImages(runner(ran("", 2, "kit: scan failed")), 9).catch((x) => x);
  expect(String(e.message ?? e)).toMatch(/scan failed/);
});
