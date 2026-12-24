/** The PR description rules of scripts/pr-decision-lines.mjs (kit-research B324 and B327). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(ROOT, "scripts", "pr-decision-lines.mjs");
type File = { additions: number; path: string };
const { problems, parseFiles } = (await import(pathToFileURL(SCRIPT).href)) as {
  problems: (pr: { body: string; authorType: string; files: File[]; rules: unknown }) => string[];
  parseFiles: (text: string) => File[];
};
const rules: unknown = JSON.parse(
  readFileSync(join(ROOT, ".github", "kit-protected-paths.json"), "utf8"),
);
const CARD =
  "**For users:** a.\n**Risk:** low.\n**Not verified:** macOS.\n**Judgement call:** none.\n\nMore.";
const LEDGER = "contracts/gate-bypass-ledger.tsv";
const check = (body: string, paths: string[], authorType = "User") =>
  problems({ body, authorType, rules, files: paths.map((path) => ({ additions: 1, path })) });

describe("the four decision lines", () => {
  it("are asked of a pull request that changes a protected path, and of no other", () => {
    assert.deepEqual(check("Text.", ["src/usage.ts", "docs/FEATURES.md"]), []);
    assert.match(
      check("Text.", ["src/config.ts"])[0] ?? "",
      /line 1 must start with "\*\*For users/,
    );
    assert.deepEqual(check(CARD, ["src/config.ts"]), []);
    const template = "<!-- Agents: identify the worker\r\n     on a line of its own. -->\r\n";
    assert.deepEqual(check(`${template}<!-- kit-agent: x -->\r\n${CARD}`, ["src/config.ts"]), []);
    assert.deepEqual(check("Bumps a scanner.", [".github/workflows/ci.yml"], "Bot"), []);
  });

  it("come first, in order, and say something", () => {
    const at = (body: string) => check(body, ["src/config.ts"])[0] ?? "";
    assert.match(at(`## Summary\n${CARD}`), /line 1/);
    assert.match(
      at(CARD.replace("**Risk:** low.\n", "")),
      /line 2 must start with "\*\*Risk:\*\*"/,
    );
    assert.match(at(CARD.replace("macOS.", "")), /"\*\*Not verified:\*\*" says nothing/);
  });
});

describe("the gate ledger", () => {
  it("gets a row from a change to a gate module, or the description says why not", () => {
    const gate = ["src/install-gate-words.ts"];
    assert.match(check(CARD, gate)[0] ?? "", /got no new row/);
    assert.deepEqual(check(CARD, [...gate, LEDGER]), []);
    assert.deepEqual(
      check(`${CARD}\n\n**No ledger row:** a rename, no verdict changes.`, gate),
      [],
    );
    assert.match(check(`${CARD}\n\n**No ledger row:** no`, gate)[0] ?? "", /got no new row/);
    assert.deepEqual(check(CARD, ["src/install-gate-words.test.ts"]), []);
  });
});

describe("the script", () => {
  const run = (env: Record<string, string>) =>
    spawnSync(process.execPath, [SCRIPT], { encoding: "utf8", env: { ...process.env, ...env } });

  it("exits 1 with an annotation, and never passes a file list it could not read", () => {
    const bad = run({ PR_BODY: "x", PR_AUTHOR_TYPE: "User", PR_FILES: "3\tsrc/config.ts" });
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /^::error title=PR description::/);
    const ok = run({ PR_BODY: CARD, PR_AUTHOR_TYPE: "User", PR_FILES: "3\tsrc/config.ts\n" });
    assert.equal(ok.status, 0, ok.stdout);
    assert.equal(run({ PR_BODY: CARD, PR_AUTHOR_TYPE: "User", PR_FILES: "" }).status, 1);
    assert.throws(() => parseFiles("src/config.ts"), /unreadable changed-file line/);
  });
});
