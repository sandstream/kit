import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  checkTrackedBinaries,
  readBinaryAllow,
  SCAN_LIMIT,
  type Scan,
} from "./check-tracked-binaries.js";
import type { MalwareScanResult } from "./malware-scan.js";
import type { BinaryInventory, BinaryKind, TrackedBinary } from "./tracked-binaries.js";
import { tree } from "./triage-clone.test-support.js";

const bin = (
  path: string,
  kind: BinaryKind = "ELF executable",
  blob = `blob-${path}`,
): TrackedBinary => ({
  path,
  blob,
  kind,
  size: 4096,
});
const inv = (...binaries: TrackedBinary[]): BinaryInventory => ({
  binaries,
  filesRead: 9,
  gaps: [],
});
const result = (
  verdict: MalwareScanResult["verdict"],
  signatures: string[] = [],
): MalwareScanResult => ({
  verdict,
  signatures,
  ranScanner: verdict === "clean" || verdict === "malicious",
  isGap: verdict !== "clean" && verdict !== "malicious",
  detail: verdict,
});
const scanning =
  (verdict: MalwareScanResult["verdict"], seen: string[] = []): Scan =>
  async (p) => {
    seen.push(p);
    return result(verdict, verdict === "malicious" ? ["Eicar-Test-Signature"] : []);
  };
const allow = (entries: string) => ({ ".kit.toml": entries });
const entry = (path: string, blob: string, reason = "pinned upstream build, checksum in README") =>
  `[[scan.binary_allow]]\npath = "${path}"\nblob = "${blob}"\nreason = "${reason}"\n`;

describe("tracked binaries row: what passes", () => {
  it("passes with no binary, and skips outside a git work tree", async (t) => {
    const root = tree(t, {});
    const [none] = await checkTrackedBinaries(root, { inventory: inv(), scan: scanning("clean") });
    assert.equal(none!.status, "pass");
    assert.match(none!.detail, /no executable, compiled or archive file among 9 tracked file/);
    const [skip] = await checkTrackedBinaries(root, {
      inventory: { ...inv(), notGit: true },
      scan: scanning("clean"),
    });
    assert.equal(skip!.status, "skip");
  });

  it("warns, never passes, when the inventory is incomplete", async (t) => {
    const [row] = await checkTrackedBinaries(tree(t, {}), {
      inventory: { ...inv(), gaps: ["file limit reached (20000)"] },
      scan: scanning("clean"),
    });
    assert.deepEqual([row!.status, row!.severity], ["warn", "low"]);
    assert.match(row!.detail, /incomplete: file limit reached/);
  });

  it("passes when every binary is accepted with its blob id, and scans none of them", async (t) => {
    const root = tree(t, allow(entry("tool", "blob-tool")));
    const seen: string[] = [];
    const [row] = await checkTrackedBinaries(root, {
      inventory: inv(bin("tool")),
      scan: scanning("clean", seen),
    });
    assert.equal(row!.status, "pass");
    assert.match(row!.detail, /1 tracked binary file\(s\), each accepted/);
    assert.deepEqual(seen, []);
  });
});

describe("tracked binaries row: what warns or fails", () => {
  it("warns medium on an executable, low on an archive only, and lists a changed accepted one again", async (t) => {
    const root = tree(t, allow(entry("tool", "old-blob")));
    const [exe] = await checkTrackedBinaries(root, {
      inventory: inv(bin("tool")),
      scan: scanning("clean"),
    });
    assert.deepEqual([exe!.status, exe!.severity], ["warn", "medium"]);
    assert.match(
      exe!.detail,
      /tool \(ELF executable, 4 KB, changed since accepted\); ClamAV found nothing/,
    );
    assert.match(exe!.suggestion!, /blob = "blob-tool"/);
    const [zip] = await checkTrackedBinaries(root, {
      inventory: inv(bin("a.zip", "zip archive")),
      scan: scanning("clean"),
    });
    assert.deepEqual([zip!.status, zip!.severity], ["warn", "low"]);
  });

  it("fails high on a ClamAV hit", async (t) => {
    const [row] = await checkTrackedBinaries(tree(t, {}), {
      inventory: inv(bin("x")),
      scan: scanning("malicious"),
    });
    assert.deepEqual([row!.status, row!.severity], ["fail", "high"]);
    assert.match(row!.detail, /ClamAV found malware: x: Eicar-Test-Signature/);
  });

  it("names a scan that did not run instead of calling the files clean", async (t) => {
    const root = tree(t, {});
    const [missing] = await checkTrackedBinaries(root, {
      inventory: inv(bin("x")),
      scan: scanning("not-installed"),
    });
    assert.match(missing!.detail, /not malware-scanned: ClamAV is not installed/);
    const many = Array.from({ length: SCAN_LIMIT + 2 }, (_, i) => bin(`b${i}`));
    const seen: string[] = [];
    const [capped] = await checkTrackedBinaries(root, {
      inventory: inv(...many),
      scan: scanning("clean", seen),
    });
    assert.equal(seen.length, SCAN_LIMIT);
    assert.match(capped!.detail, /not malware-scanned: 2 over the scan limit/);
    assert.match(capped!.detail, /\+7 more/);
  });
});

describe("readBinaryAllow", () => {
  it("keeps entries with a path, a blob and a non-empty reason, and nothing else", (t) => {
    const root = tree(
      t,
      allow(
        entry("a", "1") +
          entry("b", "2", " ") +
          '[[scan.binary_allow]]\npath = "c"\nreason = "no blob"\n',
      ),
    );
    assert.deepEqual([...readBinaryAllow(root).keys()], ["a"]);
    assert.equal(readBinaryAllow(tree(t, { ".kit.toml": "not = [toml" })).size, 0);
  });
});
