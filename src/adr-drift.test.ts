import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { adrDrift } from "./adr-drift.js";
import { loadAdrs } from "./commands/adr.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const adr = (id: string, status: string, body: string) =>
  `---\nid: ${id}\ntitle: t\nstatus: ${status}\n---\n\n${body}\n`;

describe("adrDrift", () => {
  it("names a deleted file an accepted ADR still points at, and nothing else", (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-adr-drift-"));
    t.after(() => rmTemp(root));
    const git = (...args: string[]) =>
      execFileSync("git", [
        "-C",
        root,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@other.example",
        ...args,
      ]);
    mkdirSync(join(root, "docs", "adr"), { recursive: true });
    mkdirSync(join(root, "src"));
    for (const f of ["gone.ts", "kept.ts"]) writeFileSync(join(root, "src", f), "export {};\n");
    const names =
      "`src/gone.ts` and `src/kept.ts`, `src/never.ts`, `config/x.toml`.\n\nAgain `src/gone.ts`.";
    writeFileSync(join(root, "docs", "adr", "0001-a.md"), adr("ADR-0001", "accepted", names));
    writeFileSync(join(root, "docs", "adr", "0002-b.md"), adr("ADR-0002", "superseded", names));
    git("init", "-q");
    git("add", "-A");
    git("commit", "-qm", "a", "--no-gpg-sign");
    assert.deepEqual(adrDrift(root, loadAdrs(root)), []);
    rmSync(join(root, "src", "gone.ts"));
    assert.deepEqual(adrDrift(root, loadAdrs(root)), [
      { adrId: "ADR-0001", file: "docs/adr/0001-a.md", line: 7, path: "src/gone.ts" },
    ]);
  });
});
