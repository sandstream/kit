import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { harnessAccountLines, projectSecretLines } from "./panic-project-checklist.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("panic project checklist", () => {
  const dirs: string[] = [];
  const fresh = (): string => {
    const d = mkdtempSync(join(tmpdir(), "kit-panic-cl-"));
    dirs.push(d);
    return d;
  };
  afterEach(() => dirs.splice(0).forEach(rmTemp));

  it("groups .kit.toml names by backend and adds template-only names once", async () => {
    const root = fresh();
    writeFileSync(
      join(root, ".kit.toml"),
      '[secrets.keys]\nA_KEY = { source = "doppler", name = "A_KEY" }\nB_KEY = { source = "doppler", name = "B_KEY" }\n',
    );
    writeFileSync(join(root, ".env.example"), "A_KEY=\nC_KEY=placeholder-value\n");
    const text = (await projectSecretLines(root)).map((l) => l.text);
    assert.deepEqual(text, [
      "[ ] doppler: A_KEY, B_KEY  (plan: kit secrets incident doppler)",
      "[ ] .env.example only: C_KEY  (rotate at each provider)",
    ]);
  });

  it("warns when .kit.toml declares no keys and there is no template", async () => {
    const root = fresh();
    writeFileSync(join(root, ".kit.toml"), "version = 1\n");
    const lines = await projectSecretLines(root);
    assert.equal(lines.length, 1);
    assert.equal(lines[0].warn, true);
    assert.match(lines[0].text, /^no \[secrets\.keys\] in \.kit\.toml/);
  });

  it("maps Gemini CLI to Google and names a harness kit has no account for", () => {
    const root = fresh();
    mkdirSync(join(root, ".gemini"));
    writeFileSync(join(root, ".cursorrules"), "x\n");
    const text = harnessAccountLines(root).map((l) => l.text);
    assert.equal(text.length, 2);
    assert.match(text[0], /^\[ \] Cursor → Cursor/);
    assert.match(text[1], /^\[ \] Gemini CLI → Google: .*myaccount\.google\.com/);
  });
});
