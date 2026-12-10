/**
 * kit-research rivanorth-oko-dark-web-monitoring-vs-kit: kit looked only inside the project. This
 * row lists the credential files in the home directory that an infostealer collects, with their
 * age, and never reads a value out.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import {
  checkPlaintextCredentials,
  findPlaintextCredentials,
  isUnencryptedPrivateKey,
  judgePlaintextCredentials,
} from "./check-plaintext-credentials.js";
import { securityCheckToJson } from "./check-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NOW = Date.parse("2026-11-22T00:00:00Z");
const DAY = 86_400_000;
const SECRET = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYzz";

function home(t: { after(fn: () => void): void }) {
  const dir = mkdtempSync(join(tmpdir(), "kit-plain-cred-"));
  t.after(() => rmTemp(dir));
  const put = (rel: string, body: string, daysOld = 1, mode = 0o600) => {
    const p = join(dir, ...rel.split("/"));
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, body);
    chmodSync(p, mode);
    const at = new Date(NOW - daysOld * DAY);
    utimesSync(p, at, at);
  };
  return { dir, put };
}

/** An OpenSSH private key header with the given cipher name. */
function opensshKey(cipher: string): string {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(cipher.length);
  const head = Buffer.concat([Buffer.from("openssh-key-v1\0", "latin1"), len, Buffer.from(cipher)]);
  const body = Buffer.concat([head, Buffer.alloc(64, 7)]).toString("base64");
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

describe("findPlaintextCredentials", () => {
  it("finds credential files by marker and ignores configs without one", (t) => {
    const { dir, put } = home(t);
    put(
      ".aws/credentials",
      `[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = ${SECRET}\n`,
    );
    put(".npmrc", "registry=https://registry.npmjs.org/\n");
    put(".docker/config.json", '{"credsStore": "desktop"}');
    put(".config/gh/hosts.yml", `github.com:\n    oauth_token: gho_${"a".repeat(36)}\n`);
    const found = findPlaintextCredentials(dir, NOW).map((c) => c.shown);
    assert.deepEqual(found, ["~/.aws/credentials", "~/.config/gh/hosts.yml"]);
  });

  it("counts an SSH key without a passphrase and not one with", (t) => {
    const { dir, put } = home(t);
    put(".ssh/id_ed25519", opensshKey("none"));
    put(".ssh/id_rsa", opensshKey("aes256-ctr"));
    put(".ssh/id_ed25519.pub", "ssh-ed25519 AAAA\n");
    assert.deepEqual(
      findPlaintextCredentials(dir, NOW).map((c) => c.shown),
      ["~/.ssh/id_ed25519"],
    );
  });

  it("finds a key by its content, whatever its name, and skips files that are not keys", (t) => {
    const { dir, put } = home(t);
    put(".ssh/work_rsa", opensshKey("none"));
    put(
      ".ssh/github.pem",
      "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n",
    );
    put(".ssh/deploy_key", opensshKey("aes256-ctr"));
    put(".ssh/work_rsa.pub", `ssh-rsa AAAA ${opensshKey("none")}`);
    put(".ssh/known_hosts", `github.com ssh-ed25519 AAAA\n${opensshKey("none")}`);
    put(".ssh/config", "Host *\n  IdentityFile ~/.ssh/work_rsa\n");
    put(".ssh/authorized_keys", "ssh-ed25519 AAAA\n");
    put(".ssh/huge_key", opensshKey("none") + "x".repeat(300 * 1024));
    mkdirSync(join(dir, ".ssh", "sockets", "nested_key"), { recursive: true });
    assert.deepEqual(
      findPlaintextCredentials(dir, NOW).map((c) => c.shown),
      ["~/.ssh/github.pem", "~/.ssh/work_rsa"],
    );
  });

  it("follows a symlinked key, as a dotfiles manager makes, but not one to a directory or FIFO", (t) => {
    const { dir, put } = home(t);
    put("dotfiles/ssh/id_rsa", opensshKey("none"));
    mkdirSync(join(dir, "dotfiles", "ssh", "keys"), { recursive: true });
    const ssh = join(dir, ".ssh");
    mkdirSync(ssh, { recursive: true });
    try {
      symlinkSync(join(dir, "dotfiles", "ssh", "id_rsa"), join(ssh, "id_rsa"));
      symlinkSync(join(dir, "dotfiles", "ssh", "keys"), join(ssh, "keys_link"));
    } catch {
      t.skip("creating a symlink needs a privilege on Windows");
      return;
    }
    if (process.platform !== "win32") {
      execFileSync("mkfifo", [join(dir, "dotfiles", "pipe")]);
      symlinkSync(join(dir, "dotfiles", "pipe"), join(ssh, "pipe_key"));
    }
    assert.deepEqual(
      findPlaintextCredentials(dir, NOW).map((c) => c.shown),
      ["~/.ssh/id_rsa"],
    );
  });

  it("records the age, and on POSIX whether other accounts can read the file", (t) => {
    const { dir, put } = home(t);
    put(".netrc", "machine x.example login me password hunter2hunter2\n", 120, 0o644);
    const [c] = findPlaintextCredentials(dir, NOW, "linux");
    assert.equal(c?.ageDays, 120);
    if (process.platform !== "win32") assert.equal(c?.othersCanRead, true);
    assert.equal(findPlaintextCredentials(dir, NOW, "win32")[0]?.othersCanRead, false);
  });
});

describe("isUnencryptedPrivateKey", () => {
  it("reads the cipher name of an OpenSSH key and the header of a PEM key", () => {
    assert.equal(isUnencryptedPrivateKey(opensshKey("none")), true);
    assert.equal(isUnencryptedPrivateKey(opensshKey("aes256-ctr")), false);
    assert.equal(isUnencryptedPrivateKey("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"), true);
    assert.equal(
      isUnencryptedPrivateKey("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"),
      false,
    );
    assert.equal(isUnencryptedPrivateKey("ssh-ed25519 AAAA"), false);
  });
});

describe("judgePlaintextCredentials", () => {
  const cred = (over: Partial<Parameters<typeof judgePlaintextCredentials>[0][number]> = {}) => ({
    shown: "~/.npmrc",
    what: "npm token",
    ageDays: 3,
    othersCanRead: false,
    ...over,
  });

  it("passes with none, and says how many locations it checked", () => {
    const [r] = judgePlaintextCredentials([]);
    assert.equal(r?.status, "pass");
    assert.match(r?.detail ?? "", /none found \(\d+ known locations checked/);
  });

  it("passes but lists fresh, private files", () => {
    const [r] = judgePlaintextCredentials([cred()]);
    assert.equal(r?.status, "pass");
    assert.match(r?.detail ?? "", /~\/\.npmrc \(npm token, written 3 d ago\)/);
  });

  it("warns on a stale file and on one other accounts can read", () => {
    const [stale] = judgePlaintextCredentials([cred({ ageDays: 200 })]);
    assert.equal(stale?.status, "warn");
    assert.match(stale?.suggestion ?? "", /not rewritten in 90 days/);
    const [open] = judgePlaintextCredentials([cred({ othersCanRead: true })]);
    assert.equal(open?.status, "warn");
    assert.match(open?.suggestion ?? "", /chmod 600/);
  });

  it("labels each file that triggers the warning without claiming a line", () => {
    const [r] = judgePlaintextCredentials([
      cred(),
      cred({ shown: "~/.netrc", othersCanRead: true }),
      cred({ shown: "~/.pypirc", ageDays: 90, othersCanRead: true }),
      cred({ shown: "~/.pgpass", ageDays: 91 }),
    ]);
    assert.equal(r.status, "warn");
    assert.equal(r.expectedReportedFindingCount, 3);
    const json = securityCheckToJson(r);
    assert.equal(json.scanIncomplete, undefined);
    assert.equal(Object.hasOwn(json, "expectedReportedFindingCount"), false);
    assert.deepEqual(
      json.findingSources,
      [
        [{ file: "~/.netrc", pattern: "plaintext-credential-permissions" }],
        [
          { file: "~/.pypirc", pattern: "plaintext-credential-permissions" },
          { file: "~/.pypirc", pattern: "plaintext-credential-age" },
        ],
        [{ file: "~/.pgpass", pattern: "plaintext-credential-age" }],
      ].map((reported) => ({ severity: "medium", evidence: { status: "missing", reported } })),
    );
  });
});

describe("checkPlaintextCredentials", () => {
  it("never prints a value", (t) => {
    const { dir, put } = home(t);
    put(".aws/credentials", `[default]\naws_secret_access_key = ${SECRET}\n`, 400);
    const out = JSON.stringify(checkPlaintextCredentials(dir, NOW));
    assert.match(out, /~\/\.aws\/credentials/);
    assert.equal(out.includes(SECRET), false);
    assert.equal(out.includes(dir), false, "the home path itself is not printed");
  });
});

describe("kit check's agent-config rows include it", () => {
  it("reports a credential file in the given home", async (t) => {
    const { dir, put } = home(t);
    put(".npmrc", `//registry.npmjs.org/:_authToken=npm_${"a".repeat(36)}\n`);
    const { checkAgentConfig } = await import("./check-agent-config.js");
    const rows = await checkAgentConfig(join(dir, "project-that-does-not-exist"), dir, {});
    const row = rows.find((r) => r.name === "plaintext credentials in the home directory");
    assert.match(row?.detail ?? "", /~\/\.npmrc \(npm token/);
  });
});
