/**
 * The credential paths `kit agent-config` denies to Claude Code's Read tool and sandbox
 * (`CREDENTIAL_DIRS`, `CREDENTIAL_FILES`) and the home credential stores `gate-bash` refuses
 * printing (`src/home-credential-stores.ts`, #1700) name the same stores (kit-research
 * `ai-security-fundamentals-vs-kit`). On main before this change, `~/.azure` and `~/.kube/config`
 * were refused in gate-bash but had no Read deny rule.
 *
 * `STORE_EXAMPLES` holds one file per store family in `home-credential-stores.ts`; a family added
 * there adds an example here, and this test then asks for its deny rule.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  CREDENTIAL_DIRS,
  CREDENTIAL_FILES,
  CREDENTIAL_PATHS,
  KIT_READ_DENY_RULES,
} from "./agent-config-strict.js";
import { isHomeCredentialStore } from "./home-credential-stores.js";

const STORE_EXAMPLES = [
  "~/.ssh/id_ed25519",
  "~/.aws/credentials",
  "~/.gnupg/private-keys-v1.d/key.key",
  "~/.config/gcloud/credentials.db",
  "~/.azure/msal_token_cache.json",
  "~/.azure/accessTokens.json",
  "~/.kube/config",
];

/** Whether a Read deny rule kit writes covers `path`, as Claude Code reads `~/dir/**` and a file. */
function denied(path: string): boolean {
  return KIT_READ_DENY_RULES.some(
    (rule) =>
      rule === `Read(${path})` ||
      (rule.endsWith("/**)") && path.startsWith(rule.slice("Read(".length, -"**)".length))),
  );
}

describe("credential deny rules and gate-bash's home credential stores agree", () => {
  for (const path of STORE_EXAMPLES) {
    it(`${path} is a store gate-bash refuses, and a Read deny rule covers it`, () => {
      assert.equal(isHomeCredentialStore(path), true);
      assert.equal(denied(path), true);
      assert.ok(
        CREDENTIAL_PATHS.some((p) => path === p || path.startsWith(`${p}/`)),
        "sandbox denyRead covers it",
      );
    });
  }

  it("denies no credential path that holds none of the stores", () => {
    for (const dir of CREDENTIAL_DIRS) {
      assert.ok(
        STORE_EXAMPLES.some((p) => p.startsWith(`${dir}/`)),
        dir,
      );
    }
    for (const file of CREDENTIAL_FILES) assert.ok(STORE_EXAMPLES.includes(file), file);
  });

  it("denies the kube config file, not the directory kubectl caches in", () => {
    assert.ok(KIT_READ_DENY_RULES.includes("Read(~/.kube/config)"));
    assert.equal(denied("~/.kube/cache/discovery/x.json"), false);
  });
});
