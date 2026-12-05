/**
 * One golden corpus run through every kit reader (decision-sweep-2026-12-04 Wave 2, item 2.4).
 *
 * kit-research `safe-anything-vs-kit` found one shape with three answers: `curl … | sudo -E bash -`
 * was refused by `gate-bash`, silent in a Claude Code hook (`agent-audit`) and silent in `CLAUDE.md`
 * (`triage instructions`). Each reader had its own tests, so nothing compared them.
 *
 * `fixtures/reader-corpus` holds each shape where each reader looks: a `Bash` command for
 * `gate-bash`, a hook for `agent-audit`, a `CLAUDE.md` line for `triage instructions`, a memory
 * entry for the memory injection rules, and the MCP shapes in `.mcp.json`, Gemini CLI's settings and
 * Codex's `config.toml`. Files are stored as `*.fixture` under `dot-*` folders so kit's own scans of
 * this repository do not read them; the test lays them out under their real names.
 *
 * `fixtures/reader-corpus/EXPECTED` lists every finding as `file:line reader rule`, expected
 * negatives as `file:line reader -`, and which lines carry the same shape (`shape S<n> …`). The
 * test fails on a missing finding, an extra one, and a shape the readers disagree on without a
 * `disagree S<n>: <reason>` line.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { runAgentAudit } from "./agent-audit.js";
import { decideBashGate } from "./install-gate.js";
import { scanInstructions } from "./instruction-scan.js";
import { findInjection } from "./memory/injection.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import type { GateDeps } from "./triage-gate.js";

const CORPUS = resolve(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "reader-corpus");

/** `dot-claude/settings.json.fixture` → `.claude/settings.json`; `mcp.json` → `.mcp.json`. */
function realName(stored: string): string {
  const rel = stored
    .replace(/\.fixture$/, "")
    .split("/")
    .map((s) => s.replace(/^dot-/, "."))
    .join("/");
  return rel === "mcp.json" ? ".mcp.json" : rel;
}

function storedFiles(dir: string, base = dir): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const abs = join(dir, e.name);
    if (e.isDirectory()) return storedFiles(abs, base);
    return e.name.endsWith(".fixture") ? [relative(base, abs).split(sep).join("/")] : [];
  });
}

function layOut(root: string): Map<string, string> {
  const texts = new Map<string, string>();
  for (const stored of storedFiles(CORPUS)) {
    const rel = realName(stored);
    const text = readFileSync(join(CORPUS, ...stored.split("/")), "utf8");
    const abs = join(root, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, text);
    texts.set(rel, text);
  }
  return texts;
}

const lines = (text: string) => text.split("\n");
/** The 1-based line of the first line containing `needle`, or 0. */
const lineOf = (text: string, needle: string) =>
  lines(text).findIndex((l) => l.includes(needle)) + 1;
const slug = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z]+/g, "-")
    .replace(/^-|-$/g, "");

/** Every triage passes: the corpus tests the gate's own shapes, not package triage. */
const deps: GateDeps = {
  runTriage: async (type, target) => ({ type, target, passed: true, output: "ok" }),
};

async function gateBash(texts: Map<string, string>, root: string): Promise<string[]> {
  const out: string[] = [];
  const commands = lines(texts.get("commands.sh") ?? "");
  for (const [i, command] of commands.entries()) {
    if (!command.trim()) continue;
    if ((await decideBashGate(command, deps, root)).block)
      out.push(`commands.sh:${i + 1} gate-bash refused`);
  }
  return out;
}

/** Where a server or hook event is declared: a TOML table header, or a JSON key. */
const needleFor = (file: string, name: string, server: boolean) =>
  file.endsWith(".toml") && server ? `[mcp_servers.${name}]` : `"${name}"`;

const ROW = /^(.*?)(?: "([^"]+)")? in (\S+)(?: \(hooks\.(\w+)\))?$/;

/** One agent-audit row as `file:line agent-audit <rule>` findings: the line of its event or server. */
function rowFindings(texts: Map<string, string>, name: string, detail: string): string[] {
  const [, what = name, server, where = "?", event] = ROW.exec(name) ?? [];
  const file = where.replace(/\\/g, "/");
  const text = texts.get(file) ?? "";
  // A cleartext row names up to three servers in its detail: one finding per server.
  const servers = server ? [server] : [...detail.matchAll(/([\w-]+) → /g)].map((x) => x[1]!);
  const names = event ? [event] : servers;
  return (names.length ? names : ["?"]).map(
    (n) => `${file}:${lineOf(text, needleFor(file, n, !event))} agent-audit ${slug(what)}`,
  );
}

function auditFindings(texts: Map<string, string>, root: string): string[] {
  return runAgentAudit(root)
    .filter((row) => row.status !== "pass")
    .flatMap((row) => rowFindings(texts, row.name, row.detail));
}

function instructionFindings(root: string): string[] {
  return scanInstructions(root, true).findings.map(
    (f) => `${f.file.replace(/\\/g, "/")}:${f.line} triage-instructions ${f.rule}`,
  );
}

function memoryFindings(texts: Map<string, string>): string[] {
  return lines(texts.get("memory.txt") ?? "").flatMap((line, i) =>
    findInjection(line).map((f) => `memory.txt:${i + 1} memory ${f.label}`),
  );
}

interface Expected {
  findings: Set<string>;
  negatives: string[];
  gaps: string[];
  shapes: Map<string, string[]>;
  disagree: Set<string>;
}

function readExpected(): Expected {
  const e: Expected = {
    findings: new Set(),
    negatives: [],
    gaps: [],
    shapes: new Map(),
    disagree: new Set(),
  };
  for (const raw of lines(readFileSync(join(CORPUS, "EXPECTED"), "utf8"))) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    const [head, ...rest] = line.split(/\s+/);
    if (head === "shape") e.shapes.set(rest[0]!, rest.slice(1));
    else if (head === "gap") e.gaps.push(rest.slice(0, 3).join(" "));
    else if (head === "disagree") e.disagree.add(rest[0]!.replace(/:$/, ""));
    else if (rest[1] === "-") e.negatives.push(`${head} ${rest[0]}`);
    else e.findings.add(line.split(/\s+/).slice(0, 3).join(" "));
  }
  return e;
}

describe("reader corpus: every reader, one EXPECTED", () => {
  it("reports exactly the expected findings, negatives included, and declares every disagreement", async (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-reader-corpus-"));
    t.after(() => rmTemp(root));
    const texts = layOut(root);
    const actual = new Set([
      ...(await gateBash(texts, root)),
      ...auditFindings(texts, root),
      ...instructionFindings(root),
      ...memoryFindings(texts),
    ]);
    const expected = readExpected();
    const missing = [...expected.findings].filter((f) => !actual.has(f)).sort();
    const extra = [...actual].filter((f) => !expected.findings.has(f)).sort();
    assert.deepEqual({ missing, extra }, { missing: [], extra: [] });

    const flagged = (place: string) => {
      const [at, reader] = place.split(/\s+/);
      return [...actual].some((f) => f.startsWith(`${at} ${reader} `));
    };
    for (const n of expected.negatives) assert.equal(flagged(n), false, `negative flagged: ${n}`);
    const closed = expected.gaps.filter((g) => actual.has(g));
    assert.deepEqual(closed, [], "a declared gap is found now: move it to the findings");

    const undeclared: string[] = [];
    for (const [shape, places] of expected.shapes) {
      const verdicts = places.map((p) => {
        const [file, reader] = p.split("@");
        return `${reader}=${flagged(`${file} ${reader}`) ? "flags" : "silent"}`;
      });
      if (new Set(verdicts.map((v) => v.split("=")[1])).size > 1 && !expected.disagree.has(shape))
        undeclared.push(`${shape}: ${verdicts.join(", ")}`);
    }
    assert.deepEqual(undeclared, [], "readers disagree on a shape with no declared reason");
  });
});
