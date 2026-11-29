/**
 * docs/FEATURES.md says where the gate stops: a program that is not an agent (a desktop app, an
 * installer) writes agent config without an agent tool call, so no pre-tool hook fires and kit sees
 * the write only at the next `kit check` or `kit agent-audit`. Postman's desktop app enabled a plugin
 * and trusted its own Codex hook that way (kit-research `postman-agent-plugin-auto-install-vs-kit`),
 * and the feature list implied the gate covered every way agent config changes.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("docs/FEATURES.md lists non-agent writers of agent config as not covered", () => {
  it("says they never pass through the gate and are seen only after the fact", () => {
    const features = readFileSync(resolve(root, "docs", "FEATURES.md"), "utf8");
    const para = features
      .split(/\r?\n\r?\n/)
      .find((p) => p.startsWith("**Not covered: agent config written by programs that are not"));
    assert.ok(para, "docs/FEATURES.md has the non-agent writers paragraph");
    assert.match(para, /desktop app/);
    assert.match(para, /installer/);
    assert.match(para, /never passes through the gate/);
    assert.match(para, /only after the fact/);
    assert.match(para, /`kit check`/);
    assert.match(para, /`kit agent-audit`/);
  });
});
