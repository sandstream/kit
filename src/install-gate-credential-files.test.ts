import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { isCredentialFile } from "./install-gate-credential-files.js";

describe("isCredentialFile", () => {
  it("names forge-token files and SSH private keys however home is spelled", () => {
    for (const path of [
      "~/.git-credentials",
      "$HOME/.git-credentials",
      "${HOME}/.config/gh/hosts.yml",
      "/root/.netrc",
      "~/.ssh/id_ed25519",
      "$HOME/.ssh/id_rsa",
      join("C:", "Users", "u", ".ssh", "id_ecdsa"),
      "C:\\Users\\u\\.ssh\\id_rsa",
    ]) {
      assert.equal(isCredentialFile(path), true, path);
    }
  });

  it("leaves public keys, known_hosts and ordinary files alone", () => {
    for (const path of [
      "~/.ssh/id_ed25519.pub",
      "~/.ssh/known_hosts",
      "~/.ssh/config",
      "id_rsa",
      "build.log",
      "payload.json",
      ".env",
    ]) {
      assert.equal(isCredentialFile(path), false, path);
    }
  });
});
