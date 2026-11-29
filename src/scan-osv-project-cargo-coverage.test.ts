import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { test } from "node:test";
import { readOsvReport } from "./osv-report.js";
import {
  observeOsvCargoSources,
  readOsvProjectCargoCoverage,
} from "./scan-osv-project-cargo-coverage.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const registry = "registry+https://github.com/rust-lang/crates.io-index";
const lock = [
  "version = 3",
  "[[package]]",
  'name = "alpha"',
  'version = "1.0.0"',
  `source = "${registry}"`,
  `checksum = "${"a".repeat(64)}"`,
  "",
].join("\n");

function workspace(run: (root: string) => void): void {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "kit-osv-cargo-")));
  try {
    writeFileSync(join(root, "Cargo.lock"), lock);
    run(root);
  } finally {
    rmTemp(root);
  }
}

function claim(path: string, type = "lockfile") {
  return {
    source: { type, path },
    packages: [{ package: { name: "alpha", version: "1.0.0", ecosystem: "crates.io" } }],
  };
}

function report(...results: ReturnType<typeof claim>[]) {
  return readOsvReport(JSON.stringify({ results }));
}

test("accepts a different spelling of the same stable Cargo lockfile", () => {
  workspace((root) => {
    mkdirSync(join(root, "sub"));
    const plan = observeOsvCargoSources(root, ["Cargo.lock"]);
    const scan = report(claim([root, "sub", "..", "Cargo.lock"].join(sep)));
    assert.equal(readOsvProjectCargoCoverage(plan, scan), undefined);
  });
});

test("refuses Cargo coverage when the observed bytes change during the scan", () => {
  workspace((root) => {
    const plan = observeOsvCargoSources(root, ["Cargo.lock"]);
    writeFileSync(join(root, "Cargo.lock"), lock.replace("1.0.0", "2.0.0"));
    const gap = readOsvProjectCargoCoverage(plan, report(claim("Cargo.lock")));
    assert.equal(gap?.status, "partial");
    assert.match(gap?.reason ?? "", /changed during the scan/);
  });
});

test("refuses a report that repeats one Cargo source under different labels", () => {
  workspace((root) => {
    const plan = observeOsvCargoSources(root, ["Cargo.lock"]);
    const gap = readOsvProjectCargoCoverage(
      plan,
      report(claim("Cargo.lock"), claim(join(root, "Cargo.lock"))),
    );
    assert.equal(gap?.status, "partial");
    assert.match(gap?.reason ?? "", /ambiguous/);
  });
});

test("refuses a Cargo source that was unobserved before the report", () => {
  workspace((root) => {
    const plan = observeOsvCargoSources(root, []);
    const gap = readOsvProjectCargoCoverage(plan, report(claim("Cargo.lock")));
    assert.equal(gap?.status, "partial");
    assert.match(gap?.reason ?? "", /unobserved/);
  });
});

test("refuses a different reported source type for a Cargo lockfile", () => {
  workspace((root) => {
    const plan = observeOsvCargoSources(root, ["Cargo.lock"]);
    const gap = readOsvProjectCargoCoverage(plan, report(claim("Cargo.lock", "sbom")));
    assert.equal(gap?.status, "partial");
  });
});

test(
  "rejects a Cargo source that leaves the planned path through a symlink before a parent segment",
  { skip: process.platform === "win32" && "This fixture uses POSIX symlink traversal" },
  () => {
    workspace((root) => {
      const alternate = join(root, "alternate");
      const sink = join(alternate, "sink");
      mkdirSync(sink, { recursive: true });
      writeFileSync(join(alternate, "Cargo.lock"), lock.replace("alpha", "beta"));
      symlinkSync(sink, join(root, "link"));
      const plan = observeOsvCargoSources(root, ["Cargo.lock"]);
      const scan = report(claim(["link", "..", "Cargo.lock"].join(sep)));
      const gap = readOsvProjectCargoCoverage(plan, scan);
      assert.equal(gap?.status, "partial");
      assert.match(gap?.reason ?? "", /could not be verified/);
    });
  },
);

test(
  "refuses a report against the old physical root after the project alias moves",
  { skip: process.platform === "win32" && "This fixture replaces a POSIX directory symlink" },
  () => {
    workspace((root) => {
      const original = join(root, "original");
      const changed = join(root, "changed");
      const alias = join(root, "alias");
      for (const directory of [original, changed]) {
        mkdirSync(directory);
        writeFileSync(join(directory, "Cargo.lock"), lock);
      }
      symlinkSync(original, alias);
      const plan = observeOsvCargoSources(alias, ["Cargo.lock"]);
      unlinkSync(alias);
      symlinkSync(changed, alias);
      const gap = readOsvProjectCargoCoverage(plan, report(claim(join(original, "Cargo.lock"))));
      assert.equal(gap?.status, "partial");
      assert.match(gap?.reason ?? "", /source directory changed/);
    });
  },
);
