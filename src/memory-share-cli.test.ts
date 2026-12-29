import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { outsideAgentSession } from "./cli-run.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "cli.js");

describe("kit memory share CLI", () => {
  it("writes explicit operator provenance by default (#550)", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-share-cli-"));
    try {
      execFileSync(
        process.execPath,
        [
          CLI_PATH,
          "memory",
          "share",
          "--area",
          "memory",
          "--kind",
          "decision",
          "--title",
          "default provenance",
          "--body",
          "operator promoted this",
        ],
        {
          cwd: root,
          encoding: "utf8",
          env: {
            ...outsideAgentSession(),
            KIT_IDENTITY_DIR: join(root, "identity"),
            KIT_MEMORY_DB: join(root, "memory.db"),
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      const raw = readFileSync(join(root, ".kit", "shared", "memory.jsonl"), "utf8").trim();
      const entry = JSON.parse(raw) as { provenance?: string };
      assert.equal(entry.provenance, "operator");
    } finally {
      rmTemp(root);
    }
  });

  it("honors explicit derived provenance (#550)", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-share-cli-"));
    try {
      execFileSync(
        process.execPath,
        [
          CLI_PATH,
          "memory",
          "share",
          "--area",
          "memory",
          "--kind",
          "decision",
          "--title",
          "derived provenance",
          "--body",
          "kit derived this",
          "--provenance",
          "derived",
        ],
        {
          cwd: root,
          encoding: "utf8",
          env: {
            ...outsideAgentSession(),
            KIT_IDENTITY_DIR: join(root, "identity"),
            KIT_MEMORY_DB: join(root, "memory.db"),
          },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      const raw = readFileSync(join(root, ".kit", "shared", "memory.jsonl"), "utf8").trim();
      const entry = JSON.parse(raw) as { provenance?: string };
      assert.equal(entry.provenance, "derived");
    } finally {
      rmTemp(root);
    }
  });
});

describe("kit memory share in an agent session", () => {
  it("does not credit a person with an entry an agent shared", () => {
    const root = mkdtempSync(join(tmpdir(), "kit-share-cli-"));
    const env = {
      ...outsideAgentSession(),
      CLAUDECODE: "1",
      KIT_IDENTITY_DIR: join(root, "identity"),
      KIT_MEMORY_DB: join(root, "memory.db"),
    };
    const kit = (...args: string[]) =>
      execFileSync(process.execPath, [CLI_PATH, "memory", ...args], {
        cwd: root,
        encoding: "utf8",
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
    try {
      const own = ["share", "--area", "ops", "--kind", "convention", "--title", "skip flagged"];
      assert.match(kit(...own), /recorded as derived/);
      kit("share", "--area", "ops", "--title", "owner said so", "--provenance", "operator");
      const stored = readFileSync(join(root, ".kit", "shared", "memory.jsonl"), "utf8")
        .trim()
        .split("\n")
        .map((line) => (JSON.parse(line) as { provenance?: string }).provenance);
      assert.deepEqual(stored, ["derived", "operator"]);
      const shown = kit("area", "ops").split("\n");
      assert.match(shown.find((l) => l.includes("skip flagged")) ?? "", /not stated by a person/);
      assert.doesNotMatch(shown.find((l) => l.includes("owner said so")) ?? "", /not stated/);
    } finally {
      rmTemp(root);
    }
  });
});
