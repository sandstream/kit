/**
 * Live MCP filesystem mounts: the mountinfo parser on fixture text, the mcpfs layout probe, and the
 * platform gap. Shape-only fixtures; no mount is made.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { agentToolchainComponents } from "./agent-sbom.js";
import {
  findMcpMounts,
  liveMcpMounts,
  mcpLayoutTools,
  mcpMountRows,
  parseMountinfo,
  sbomMountInputs,
} from "./mcp-mounts.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

// Shape of /proc/self/mountinfo (proc(5)); names are neutral placeholders.
const MOUNTINFO = [
  "22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw",
  "25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
  "61 25 0:52 / /tmp/mcp ro,nosuid,nodev,relatime shared:30 - fuse.mcpfs-fusefs mcpfs rw,user_id=1000,group_id=1000",
  "62 25 0:53 / /srv/docs\\040share ro,relatime shared:31 - fuse example-server rw,user_id=1000",
  "63 25 0:54 / /mnt/nfs rw,relatime shared:32 - nfs4 host.example.test:/export rw",
  "not a mountinfo line",
  "",
].join("\n");

describe("parseMountinfo", () => {
  it("reads mount point, type and source, unescapes \\040, skips malformed lines", () => {
    assert.deepEqual(parseMountinfo(MOUNTINFO), [
      { mountPoint: "/proc", fsType: "proc", source: "proc" },
      { mountPoint: "/", fsType: "ext4", source: "/dev/sda1" },
      { mountPoint: "/tmp/mcp", fsType: "fuse.mcpfs-fusefs", source: "mcpfs" },
      { mountPoint: "/srv/docs share", fsType: "fuse", source: "example-server" },
      { mountPoint: "/mnt/nfs", fsType: "nfs4", source: "host.example.test:/export" },
    ]);
  });

  it("handles no optional fields", () => {
    assert.deepEqual(parseMountinfo("30 25 0:40 / /x rw - tmpfs tmpfs rw"), [
      { mountPoint: "/x", fsType: "tmpfs", source: "tmpfs" },
    ]);
  });
});

describe("findMcpMounts", () => {
  it("lists a named tool's mount and an unnamed mount in the mcpfs layout, never probing proc or nfs", () => {
    const probed: string[] = [];
    const probe = (mp: string) => {
      probed.push(mp);
      return mp === "/srv/docs share" ? 3 : null;
    };
    const found = findMcpMounts(parseMountinfo(MOUNTINFO), probe);
    assert.deepEqual(
      found.map((m) => [m.mountPoint, m.why, m.tools]),
      [
        ["/tmp/mcp", "tool", 0],
        ["/srv/docs share", "layout", 3],
      ],
    );
    assert.ok(!probed.includes("/proc") && !probed.includes("/mnt/nfs"));
  });
});

describe("mcpLayoutTools", () => {
  it(
    "counts executables in tools/ only when resources/ sits next to it",
    { skip: process.platform === "win32" ? "POSIX execute bits do not exist on Windows" : false },
    (t) => {
      const dir = mkdtempSync(join(tmpdir(), "kit-mcp-layout-"));
      t.after(() => rmTemp(dir));
      mkdirSync(join(dir, "tools"));
      writeFileSync(join(dir, "tools", "do_stuff"), "#!/bin/sh\n");
      chmodSync(join(dir, "tools", "do_stuff"), 0o755);
      writeFileSync(join(dir, "tools", "notes.txt"), "x");
      assert.equal(mcpLayoutTools(dir), null, "no resources/ yet");
      mkdirSync(join(dir, "resources"));
      assert.equal(mcpLayoutTools(dir), 1);
    },
  );
});

describe("liveMcpMounts and the agent-audit rows", () => {
  it("names the gap on macOS and Windows instead of an empty pass", () => {
    for (const platform of ["darwin", "win32"]) {
      const live = liveMcpMounts(platform, () => {
        throw new Error("must not read");
      });
      assert.equal(live.mounts.length, 0);
      assert.match(live.gap!, new RegExp(`Linux only.*${platform} mounts are not covered`));
      const rows = mcpMountRows(live);
      assert.deepEqual(
        rows.map((r) => [r.status, r.name]),
        [["skip", "live MCP mounts not read"]],
      );
    }
  });

  it("warns per mount that MCP-name gates do not see its tools", () => {
    const live = liveMcpMounts(
      "linux",
      () => MOUNTINFO,
      () => null,
    );
    const rows = mcpMountRows(live);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]!.status, "warn");
    assert.equal(rows[0]!.name, "live MCP mount at /tmp/mcp");
    assert.match(rows[0]!.detail, /mcpfs mount \(fuse\.mcpfs-fusefs from mcpfs\)/);
    assert.match(rows[0]!.detail, /run as plain executables, so MCP-name gates/);
  });

  it("names an unreadable mountinfo as a gap", () => {
    const live = liveMcpMounts("linux", () => {
      throw new Error("EACCES");
    });
    assert.match(live.gap!, /could not be read/);
  });
});

describe("kit sbom --agent: mounts are components", () => {
  it("gives one input per mount and sends the warning and the gap to the note", () => {
    const notes: [string, boolean][] = [];
    const note = (line: string, warn: boolean) => notes.push([line, warn]);
    const linux = liveMcpMounts(
      "linux",
      () => MOUNTINFO,
      () => null,
    );
    assert.deepEqual(
      sbomMountInputs(note, linux).map((m) => m.name),
      ["/tmp/mcp"],
    );
    assert.equal(sbomMountInputs(note, liveMcpMounts("darwin")).length, 0);
    assert.deepEqual(
      notes.map(([l, w]) => [l.slice(0, 22), w]),
      [
        ["MCP mount at /tmp/mcp:", true],
        ["live MCP filesystem mo", false],
      ],
    );
  });

  it("maps a mount to an mcp-mount component", () => {
    const [c] = agentToolchainComponents({
      mcpMounts: [{ name: "/tmp/mcp", source: "mcpfs mount (fuse.mcpfs from mcpfs)" }],
    });
    assert.equal(c!.purl, `pkg:generic/mcp-mount/${encodeURIComponent("/tmp/mcp")}@0.0.0`);
    assert.equal(c!.provenance, "mcp-mount: mcpfs mount (fuse.mcpfs from mcpfs)");
  });
});
