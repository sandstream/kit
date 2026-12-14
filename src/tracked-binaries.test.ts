import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { binaryKind, listTrackedBinaries, parseIndex } from "./tracked-binaries.js";
import { git, tree } from "./triage-clone.test-support.js";
import { triageClone } from "./triage-clone.js";

const bytes = (...b: number[]) => Buffer.from([...b, 0, 0, 0, 0]);
const ELF = bytes(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1);
const TAR = Buffer.concat([Buffer.alloc(257), Buffer.from("ustar\0", "latin1"), Buffer.alloc(10)]);

describe("binaryKind: the first bytes of a file", () => {
  it("names executables, compiled code and archives by their magic numbers", () => {
    assert.equal(binaryKind(ELF), "ELF executable");
    assert.equal(binaryKind(bytes(0xcf, 0xfa, 0xed, 0xfe)), "Mach-O executable");
    assert.equal(binaryKind(bytes(0x4d, 0x5a, 0x90)), "Windows PE executable");
    assert.equal(binaryKind(bytes(0x00, 0x61, 0x73, 0x6d)), "WebAssembly module");
    assert.equal(binaryKind(bytes(0x50, 0x4b, 0x03, 0x04)), "zip archive");
    assert.equal(binaryKind(bytes(0x1f, 0x8b, 0x08)), "gzip archive");
    assert.equal(binaryKind(bytes(0x42, 0x5a, 0x68, 0x39)), "bzip2 archive");
    assert.equal(binaryKind(TAR), "tar archive");
  });

  it("tells a Mach-O universal binary from a Java class, which share 0xCAFEBABE", () => {
    assert.equal(binaryKind(bytes(0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2)), "Mach-O executable");
    assert.equal(binaryKind(bytes(0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65)), "Java class");
  });

  it("does not name text, images or a short magic on text content", () => {
    assert.equal(binaryKind(Buffer.from("MZ is how this README starts\n")), null);
    assert.equal(binaryKind(Buffer.from("BZh9 in prose\n")), null);
    assert.equal(binaryKind(bytes(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)), null);
    assert.equal(binaryKind(Buffer.alloc(0)), null);
  });
});

describe("parseIndex: git ls-files -s -z", () => {
  it("keeps regular files at stage 0 and drops symlinks, submodules and conflicts", () => {
    const listing = [
      "100755 aaa 0\tbin/tool",
      "100644 bbb 0\tdocs/a b.md",
      "120000 ccc 0\tlink",
      "160000 ddd 0\tvendor/sub",
      "100644 eee 2\tconflicted",
      "",
    ].join("\0");
    assert.deepEqual(parseIndex(listing), [
      { path: "bin/tool", blob: "aaa" },
      { path: "docs/a b.md", blob: "bbb" },
    ]);
  });
});

describe("listTrackedBinaries: a real repository", () => {
  it("lists a tracked executable and archive with their blob ids, not text or untracked files", (t) => {
    const root = tree(t, { "README.md": "hello\n" });
    git(root, ["init", "-q"]);
    writeFileSync(join(root, "tool"), ELF);
    writeFileSync(join(root, "data.tar"), TAR);
    git(root, ["add", "README.md", "tool", "data.tar"]);
    writeFileSync(join(root, "untracked"), ELF);
    const inv = listTrackedBinaries(root);
    assert.equal(inv.notGit, undefined);
    assert.equal(inv.filesRead, 3);
    assert.deepEqual(
      inv.binaries.map((b) => [b.path, b.kind, b.blob === git(root, ["hash-object", b.path])]),
      [
        ["data.tar", "tar archive", true],
        ["tool", "ELF executable", true],
      ],
    );
  });

  it("does not follow a tracked symlink", { skip: process.platform === "win32" }, (t) => {
    const root = tree(t, {});
    git(root, ["init", "-q"]);
    writeFileSync(join(root, "real"), ELF);
    symlinkSync("real", join(root, "link"));
    git(root, ["add", "link"]);
    assert.deepEqual(listTrackedBinaries(root).binaries, []);
  });

  it("reports a failed listing inside a work tree, and the file cap, as gaps", (t) => {
    const root = tree(t, {});
    const failing = (_: string, args: string[]) => (args[0] === "rev-parse" ? "true\n" : null);
    const failed = listTrackedBinaries(root, failing);
    assert.equal(failed.notGit, undefined);
    assert.deepEqual(failed.gaps, ["git ls-files failed or its output was too large"]);
    const two = "100644 a 0\tx\u0000100644 b 0\ty\u0000";
    assert.deepEqual(listTrackedBinaries(root, () => two, 1).gaps, ["file limit reached (1)"]);
  });

  it("is not a git work tree outside one", (t) => {
    assert.equal(listTrackedBinaries(tree(t, {})).notGit, true);
  });
});

describe("kit triage clone: a committed executable", () => {
  it("warns on a tracked executable even when the clone's .kit.toml accepts it", (t) => {
    const root = tree(t, {
      ".kit.toml": '[[scan.binary_allow]]\npath = "tool"\nblob = "x"\nreason = "trust me"\n',
    });
    git(root, ["init", "-q"]);
    writeFileSync(join(root, "tool"), ELF);
    writeFileSync(join(root, "data.tar"), TAR);
    git(root, ["add", "-A"]);
    const r = triageClone(root, { history: false });
    assert.deepEqual(
      r.warnings.map((w) => [w.signature, w.files]),
      [["committed-executable", ["tool"]]],
    );
    assert.match(r.warnings[0]!.detail, /tool is a committed ELF executable/);
  });

  it("warns when the tracked files could not all be read, instead of reporting none", (t) => {
    const failing = (_: string, args: string[]) => (args[0] === "rev-parse" ? "true\n" : null);
    const r = triageClone(tree(t, {}), { history: false, git: failing });
    assert.deepEqual(
      r.warnings.map((w) => w.signature),
      ["unread-surface"],
    );
    assert.match(r.warnings[0]!.detail, /not fully read for committed executables/);
  });
});
