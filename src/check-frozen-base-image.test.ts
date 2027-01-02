import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  checkFrozenBaseImages,
  digestPinnedImages,
  findFrozenBaseImages,
  hasDockerUpdater,
} from "./check-frozen-base-image.js";

const DIGEST = `node:22-alpine@sha256:${"a".repeat(64)}`;
const OTHER_DIGEST = `alpine:3.24@sha256:${"b".repeat(64)}`;

describe("digestPinnedImages", () => {
  it("finds digest-pinned FROM lines across multi-stage Dockerfiles and ignores aliases/tags", () => {
    const content = [
      "# comment",
      `FROM --platform=linux/amd64 ${DIGEST} AS base`,
      "FROM base AS builder",
      "FROM node:22-alpine AS tagged",
      "FROM scratch AS empty",
      `FROM ${OTHER_DIGEST}`,
    ].join("\n");
    assert.deepEqual(digestPinnedImages(content), [DIGEST, OTHER_DIGEST]);
  });
});

describe("findFrozenBaseImages", () => {
  it("warns on digest pin without updater and passes with updater or tag pin", () => {
    assert.equal(
      findFrozenBaseImages([{ file: "Dockerfile", content: `FROM ${DIGEST}` }], false).length,
      1,
    );
    assert.equal(
      findFrozenBaseImages([{ file: "Dockerfile", content: `FROM ${DIGEST}` }], true).length,
      0,
    );
    assert.equal(
      findFrozenBaseImages([{ file: "Dockerfile", content: "FROM node:22-alpine" }], false).length,
      0,
    );
  });
});

describe("checkFrozenBaseImages", () => {
  it("reports skip, warn, and pass across repo fixtures", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-frozen-base-"));
    try {
      assert.equal((await checkFrozenBaseImages(root)).status, "skip");

      writeFileSync(join(root, "Dockerfile"), `FROM ${DIGEST} AS base\nFROM base AS runtime\n`);
      const warned = await checkFrozenBaseImages(root);
      assert.equal(warned.status, "warn");
      assert.match(warned.detail, /pinned by digest and nothing updates it/);

      mkdirSync(join(root, ".github"), { recursive: true });
      writeFileSync(
        join(root, ".github", "dependabot.yml"),
        "version: 2\nupdates:\n  - package-ecosystem: docker\n    directory: /\n",
      );
      assert.equal(hasDockerUpdater(root), true);
      assert.equal((await checkFrozenBaseImages(root)).status, "pass");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("passes when a Renovate config exists", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-frozen-renovate-"));
    try {
      writeFileSync(join(root, "Dockerfile"), `FROM ${DIGEST}\n`);
      writeFileSync(join(root, "renovate.json"), "{}\n");
      assert.equal(hasDockerUpdater(root), true);
      assert.equal((await checkFrozenBaseImages(root)).status, "pass");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
