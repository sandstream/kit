/**
 * `docker|podman run|create|pull` of an image without a digest gets a note, never a refusal
 * (kit-research `magpie-vs-kit`, Plan 5). The CLI cases drive the compiled `kit gate-bash` with
 * Claude Code and Codex payloads. Image names are shape-only placeholders; nothing is pulled.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { unpinnedImageNote } from "./install-gate-images.js";
import { parseInstallCommand } from "./install-gate.js";

const DIGEST = "sha256:" + "0".repeat(64);

describe("unpinnedImageNote", () => {
  const unpinned: Array<[string, string]> = [
    ["docker run -d ghcr.io/example-owner/example-image", "ghcr.io/example-owner/example-image"],
    ["docker run --rm -it example-image:1.2 sh", "example-image:1.2"],
    ["docker run -e KEY=value -p 8080:80 -v /a:/b --name x example-image", "example-image"],
    ["docker run -dp 8080:80 example-image:latest", "example-image:latest"],
    ["docker run --network=host example-image", "example-image"],
    ["docker container run example-image", "example-image"],
    ["docker create example-image", "example-image"],
    ["docker pull -a example-image", "example-image"],
    ["docker image pull --platform linux/amd64 example-image:1", "example-image:1"],
    ["podman run --rm docker.io/library/example-image", "docker.io/library/example-image"],
    ["podman pull localhost:5000/example-image", "localhost:5000/example-image"],
  ];
  for (const [command, image] of unpinned) {
    it(`notes ${command}`, () => {
      const note = unpinnedImageNote(command.split(" "));
      assert.ok(note?.startsWith(`container image not pinned by digest: ${image} `), String(note));
      assert.match(note ?? "", /@sha256:<digest>/);
    });
  }

  for (const command of [
    `docker run --rm example-image@${DIGEST}`,
    `docker pull ghcr.io/example-owner/example-image:1.2@${DIGEST}`,
    `podman run example-image@${DIGEST}`,
    "docker ps",
    "docker build -t example-image .",
    "docker run",
    "docker images --digests",
  ]) {
    it(`no note: ${command}`, () => assert.equal(unpinnedImageNote(command.split(" ")), null));
  }

  it("is a note on the probe, never an install", () => {
    const probe = parseInstallCommand("sudo docker run example-image && echo done");
    assert.equal(probe.isInstall, false);
    assert.equal(probe.unverifiable.length, 0);
    assert.equal(probe.notes.length, 1);
  });

  it("still reads an install later in the same command", () => {
    const probe = parseInstallCommand("docker pull example-image && npm install example-pkg");
    assert.deepEqual(probe.refs, ["npm:example-pkg"]);
    assert.equal(probe.notes.length, 1);
  });
});

describe("kit gate-bash on docker and podman (Claude Code and Codex payloads)", () => {
  const cli = fileURLToPath(new URL("./cli.js", import.meta.url));

  function gate(input: unknown) {
    const home = mkdtempSync(join(tmpdir(), "kit-gate-images-"));
    try {
      const result = spawnSync(process.execPath, [cli, "gate-bash"], {
        cwd: home,
        input: JSON.stringify(input),
        encoding: "utf8",
        timeout: 30_000,
        env: {
          ...process.env,
          HOME: home,
          USERPROFILE: home,
          KIT_NO_DOWNLOAD: "1",
          KIT_HIDE_HOOK_SKIP_BANNER: "1",
          KIT_AUDIT_ANCHOR: "0",
          KIT_NO_UPDATE_CHECK: "1",
          KIT_NON_INTERACTIVE: "1",
        },
      });
      assert.ifError(result.error);
      return result;
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }

  function shapes(command: string): Array<[string, unknown]> {
    const claude = { tool_name: "Bash", tool_input: { command } };
    return [
      ["Claude Code", claude],
      ["Codex string", { hook_event_name: "PreToolUse", ...claude }],
      [
        "Codex argv",
        {
          hook_event_name: "PreToolUse",
          tool_name: "Bash",
          tool_input: { command: ["bash", "-lc", command] },
        },
      ],
    ];
  }

  it("allows an image by tag with a note suggesting a digest", () => {
    for (const [harness, input] of shapes("docker run -d ghcr.io/example-owner/example-image")) {
      const r = gate(input);
      assert.equal(r.status, 0, `${harness}: ${r.stderr}`);
      assert.match(
        r.stderr,
        /note: container image not pinned by digest: ghcr\.io\/example-owner\/example-image \(via docker run\)/,
        harness,
      );
    }
  });

  it("allows an image by digest with no note", () => {
    for (const [harness, input] of shapes(`podman pull example-image@${DIGEST}`)) {
      const r = gate(input);
      assert.equal(r.status, 0, `${harness}: ${r.stderr}`);
      assert.doesNotMatch(r.stderr, /not pinned by digest/, harness);
    }
  });
});
