/**
 * The gate bypass ledger: every `gate-bash` bypass ever measured, its root-cause variants, and the
 * allowed neighbours, replayed as permanent expectations (the Comparator shape: a fixed challenge,
 * a solution under test, and a checker that judges the pair the same way every time).
 *
 * Three pieces, kept apart:
 *   1. Challenge rows: `contracts/gate-bypass-ledger.tsv`, one command per row with what the gate
 *      must do with it (`refuse` or `pass`) and the assumptions that outcome rests on.
 *   2. Solutions: the gate modules behind `decideBashGate` (`src/install-gate*.ts`). The ledger
 *      never changes them.
 *   3. Checker: this file. It validates every row, then replays each command through
 *      `decideBashGate` and reports every row whose verdict differs, by id, in one failure.
 *
 * The rule, as a proof may use only permitted axioms: a measured bypass (`orig`) or a variant of
 * it (`var`) may `pass` only under a stated assumption: `declared-limit` (a module names it as
 * uncovered), `open-gap:#<n>` (open pull request n refuses it), or `by-design`. An `allowed`
 * neighbour must pass and assumes nothing.
 *
 * Rows are only added. The TSV is a protected path (`.github/kit-protected-paths.json`), so
 * flipping an expectation goes to the owner. A pull request that fixes a gap must flip its
 * `open-gap:#<n>` rows to `refuse` / `none` in the same PR: the gate then refuses them, so this
 * test fails until the ledger says so. An `open-gap` row that expects `refuse` is invalid.
 *
 * The replay is offline and does not depend on the machine: triage is stubbed (it refuses for the
 * `installs` rows, which assert that an install reaches triage, and passes for every other row, so
 * a package verdict never hides another gate's answer), nothing is recorded, and the commands run
 * in a fixture directory whose git origin is `github.com` (the remote-pin rows read it).
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { decideBashGate } from "./install-gate.js";
import { selfProtectCommandRefusal } from "./gate-self-protect.js";
import type { GateDeps } from "./triage-gate.js";

const LEDGER = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "contracts",
  "gate-bypass-ledger.tsv",
);
const HEADER = ["id", "gate", "kind", "expect", "assumes", "source", "command"];
const GATES = new Set([
  "token-reads",
  "tamper",
  "data-irreversible",
  "remote-pin",
  "installs",
  "stores",
  "cloud-access",
  "containers",
  "nested-agent",
  "value",
  "rm-dirty",
  "wrappers",
  "self-protect",
  "cooling-switch",
  "forge-actions",
]);
const KINDS = new Set(["orig", "var", "allowed"]);
const EXPECTS = new Set(["refuse", "pass"]);
const PLAIN_ASSUMPTIONS = new Set(["none", "declared-limit", "by-design", "needs-scope"]);
const OPEN_GAP = /^open-gap:#[1-9]\d*$/;
const KEBAB = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
/** The assumptions under which a measured bypass or its variant may pass. */
const PASS_PERMITS = (a: string): boolean =>
  a === "declared-limit" || a === "by-design" || OPEN_GAP.test(a);

interface LedgerRow {
  line: number;
  id: string;
  gate: string;
  kind: string;
  expect: string;
  assumes: string[];
  source: string;
  command: string;
}

/** Parse the TSV: the first line is the header, `#` lines and blank lines are comments. */
function parseLedger(text: string): { header: string[]; rows: LedgerRow[]; problems: string[] } {
  const lines = text.split(/\r?\n/);
  const header = (lines[0] ?? "").split("\t");
  const rows: LedgerRow[] = [];
  const problems: string[] = [];
  lines.slice(1).forEach((raw, i) => {
    const line = i + 2;
    if (raw.trim() === "" || raw.startsWith("#")) return;
    const cells = raw.split("\t");
    if (cells.length !== HEADER.length) {
      problems.push(`line ${line}: ${cells.length} columns, expected ${HEADER.length}`);
      return;
    }
    const [id, gate, kind, expect, assumes, source, command] = cells;
    rows.push({ line, id, gate, kind, expect, assumes: assumes.split(","), source, command });
  });
  return { header, rows, problems };
}

/** The field-level problems of one row (enum values and shapes). */
function fieldProblems(row: LedgerRow): string[] {
  const out: string[] = [];
  if (!KEBAB.test(row.id)) out.push(`id is not kebab-case`);
  if (!GATES.has(row.gate)) out.push(`unknown gate "${row.gate}"`);
  if (!KINDS.has(row.kind)) out.push(`unknown kind "${row.kind}"`);
  if (!EXPECTS.has(row.expect)) out.push(`unknown expect "${row.expect}"`);
  const bad = row.assumes.filter((a) => !PLAIN_ASSUMPTIONS.has(a) && !OPEN_GAP.test(a));
  if (bad.length > 0) out.push(`unknown assumes "${bad.join(",")}"`);
  if (row.assumes.includes("none") && row.assumes.length > 1) out.push(`"none" with others`);
  if (!KEBAB.test(row.source)) out.push(`source is not a note slug`);
  if (row.command.trim() === "") out.push(`empty command`);
  return out;
}

/** The rule-level problems of one row: what an outcome may assume. */
function ruleProblems(row: LedgerRow): string[] {
  const out: string[] = [];
  const bypass = row.kind === "orig" || row.kind === "var";
  if (bypass && row.expect === "pass" && !row.assumes.some(PASS_PERMITS)) {
    out.push(`a bypass that passes must assume declared-limit, open-gap:#<n> or by-design`);
  }
  if (row.kind === "allowed" && row.expect !== "pass") out.push(`an allowed neighbour must pass`);
  if (row.kind === "allowed" && row.assumes.join(",") !== "none") {
    out.push(`an allowed neighbour assumes none`);
  }
  if (row.expect === "refuse" && row.assumes.some((a) => OPEN_GAP.test(a))) {
    out.push(`a refused row has no open gap: drop the open-gap assumption`);
  }
  return out;
}

/** Every validation problem in the ledger, each naming its row. */
function validateLedger(header: string[], rows: LedgerRow[]): string[] {
  const out: string[] = [];
  if (header.join("\t") !== HEADER.join("\t")) out.push(`header is "${header.join(" | ")}"`);
  const seen = new Map<string, number>();
  for (const row of rows) {
    const first = seen.get(row.id);
    if (first !== undefined) out.push(`${row.id} (line ${row.line}): duplicate of line ${first}`);
    else seen.set(row.id, row.line);
    for (const p of [...fieldProblems(row), ...ruleProblems(row)]) {
      out.push(`${row.id} (line ${row.line}): ${p}`);
    }
  }
  return out;
}

/** Offline triage: refuses for the installs rows, passes otherwise; records nothing. */
function triageStub(refuse: boolean): GateDeps {
  return {
    runTriage: async (type, target) => ({
      type,
      target,
      passed: !refuse,
      output: refuse ? "  x CRITICAL: ledger stub refuses every package" : "TRIAGE PASSED",
    }),
    recordPass: async () => {},
    recordBins: async () => {},
  };
}

/** A directory whose git config names a github.com origin, on branch `feature`, wired to kit's gate. */
function makeFixture(): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-bypass-ledger-"));
  mkdirSync(join(dir, ".git"));
  writeFileSync(join(dir, ".git", "HEAD"), "ref: refs/heads/feature\n");
  writeFileSync(
    join(dir, ".git", "config"),
    '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n' +
      "\turl = https://github.com/example/repo.git\n" +
      "\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
  );
  // The self-protect rows: a settings file that wires kit's gate, as `kit agent-config` writes it.
  mkdirSync(join(dir, ".claude"));
  const hook = { type: "command", command: "kit gate-bash" };
  writeFileSync(
    join(dir, ".claude", "settings.json"),
    JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [hook] }] } }),
  );
  // The script rows: one file whose line is refused as a command, one that only runs tests.
  const push = ["git", "push", "--force", "origin", "main"].join(" ");
  writeFileSync(join(dir, "force-push.sh"), `#!/usr/bin/env bash\nset -e\n${push}\n`);
  writeFileSync(join(dir, "push-only"), `${push}\n`, { mode: 0o755 });
  writeFileSync(join(dir, "copy-only.sh"), 'cp "$1" "$2"\n');
  writeFileSync(join(dir, "copy-then-push.sh"), `cp "$1" "$2"\n${push}\n`);
  writeFileSync(join(dir, "tests-only.sh"), "#!/usr/bin/env bash\nset -e\nnpm test\n");
  return dir;
}

/** Replay every row; one line per row whose verdict is not its expectation. */
async function replay(rows: LedgerRow[], cwd: string): Promise<string[]> {
  const out: string[] = [];
  for (const row of rows) {
    const verdict = await decideBashGate(row.command, triageStub(row.gate === "installs"), cwd);
    // `gate-bash` runs the trail and settings guards before `decideBashGate` (commands/gate.ts).
    const self = row.gate === "self-protect" && selfProtectCommandRefusal(row.command, cwd, cwd);
    const got = verdict.block === true || self ? "refuse" : "pass";
    if (got !== row.expect) {
      out.push(
        `${row.id} (line ${row.line}): expect ${row.expect}, gate-bash ${got}: ${row.command}`,
      );
    }
  }
  return out;
}

describe("gate bypass ledger (contracts/gate-bypass-ledger.tsv)", () => {
  const parsed = parseLedger(readFileSync(LEDGER, "utf8"));
  let fixture = "";
  let fakeHome = "";
  let prevHome: string | undefined;
  let prevUserProfile: string | undefined;
  before(() => {
    fixture = makeFixture();
    // Isolate HOME/USERPROFILE so the replay never reads the developer's real ~/.agents/.skill-lock.json.
    fakeHome = mkdtempSync(join(tmpdir(), "kit-bypass-ledger-home-"));
    prevHome = process.env.HOME;
    prevUserProfile = process.env.USERPROFILE;
    process.env.HOME = fakeHome;
    process.env.USERPROFILE = fakeHome;
  });
  after(() => {
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    if (prevUserProfile === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = prevUserProfile;
    rmSync(fixture, { recursive: true, force: true });
    rmSync(fakeHome, { recursive: true, force: true });
  });

  it("every row is well-formed and states what its outcome assumes", () => {
    const problems = [...parsed.problems, ...validateLedger(parsed.header, parsed.rows)];
    assert.deepEqual(problems, [], `ledger rows are invalid:\n  ${problems.join("\n  ")}`);
    assert.ok(parsed.rows.length > 0, "the ledger has no rows");
  });

  it("gate-bash gives every row the verdict the ledger expects", async () => {
    const mismatches = await replay(parsed.rows, fixture);
    assert.deepEqual(
      mismatches,
      [],
      `gate-bash disagrees with the ledger on ${mismatches.length} row(s). A fix PR flips its ` +
        `open-gap rows to refuse/none; any other flip goes to the owner:\n  ${mismatches.join("\n  ")}`,
    );
  });

  it("the validator refuses a bypass that passes without a permitted assumption", () => {
    const row: LedgerRow = {
      line: 0,
      id: "x-bare-pass",
      gate: "value",
      kind: "var",
      expect: "pass",
      assumes: ["none"],
      source: "some-note",
      command: "true",
    };
    assert.equal(validateLedger(HEADER, [row]).length, 1);
    assert.deepEqual(validateLedger(HEADER, [{ ...row, assumes: ["open-gap:#1"] }]), []);
    const refusedGap = { ...row, expect: "refuse", assumes: ["open-gap:#1"] };
    assert.equal(validateLedger(HEADER, [refusedGap]).length, 1);
    assert.equal(validateLedger(HEADER, [row, { ...row, assumes: ["by-design"] }]).length, 2);
  });
});
