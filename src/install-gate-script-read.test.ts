import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MAX_SCRIPT_BYTES, readScript, shebang } from "./install-gate-script-read.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("shebang names the program", () => {
  assert.equal(shebang("#!/bin/bash -e\n"), "bash");
  assert.equal(shebang("#!/usr/bin/env -S zsh -f\n"), "zsh");
  assert.equal(shebang("#!/usr/bin/env A=1 python3\r\n"), "python3");
  assert.equal(shebang("echo\n"), "");
});

it("reads a script, and says why it cannot", () => {
  const dir = mkdtempSync(join(tmpdir(), "kit-script-read-"));
  try {
    const put = (name: string, text: string) => {
      writeFileSync(join(dir, name), text);
      return join(dir, name);
    };
    assert.equal(readScript(put("a.sh", "echo\n"), "shell").kind, "text");
    assert.equal(readScript(put("full.sh", "#".repeat(MAX_SCRIPT_BYTES)), "shell").kind, "text");
    const long = readScript(put("big.sh", "echo a\n".repeat(20_000)), "shell");
    assert.ok(long.kind === "text" && long.cut !== null);
    assert.ok(long.text.length <= MAX_SCRIPT_BYTES && long.text.endsWith("\necho a"));
    assert.equal(readScript(put("nul", "a\0b"), "shell").kind, "unreadable");
    assert.equal(readScript(join(dir, "nul"), "direct").kind, "skip");
    assert.equal(readScript(put("x", "#!/usr/bin/env node\n"), "direct").kind, "skip");
    assert.equal(readScript(join(dir, "x"), "source").kind, "text");
    assert.equal(readScript(join(dir, "none"), "shell").kind, "missing");
    assert.equal(readScript(dir, "shell").kind, "unreadable");
  } finally {
    rmTemp(dir);
  }
});
