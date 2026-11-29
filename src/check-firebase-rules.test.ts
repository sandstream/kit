import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { checkFirebaseRules, locateRulesFiles } from "./check-firebase-rules.js";
import { securityCheckToJson } from "./check-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function tree(spec: Record<string, string | Buffer>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-firebase-rules-"));
  for (const [rel, content] of Object.entries(spec)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}

async function withTree<T>(
  spec: Record<string, string | Buffer>,
  fn: (dir: string) => Promise<T>,
): Promise<T> {
  const dir = tree(spec);
  try {
    return await fn(dir);
  } finally {
    rmTemp(dir);
  }
}

const firestore = (body: string): string =>
  `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n${body}\n  }\n}\n`;

describe("checkFirebaseRules: public access", () => {
  it("fails an `if true` rule on every document, critical when it opens writes", async () => {
    const r = await withTree(
      {
        "firestore.rules": firestore(
          "    match /{document=**} {\n      allow read, write: if true;\n    }",
        ),
      },
      checkFirebaseRules,
    );
    assert.equal(r.status, "fail");
    assert.equal(r.severity, "critical");
    assert.match(r.detail, /firestore\.rules:5 allow read, write if true on \/\{document=\*\*\}/);
    assert.deepEqual(r.findingSources, [
      {
        severity: "critical",
        evidence: {
          status: "located",
          locations: [{ file: "firestore.rules", line: 5, pattern: "firebase-public-allow" }],
        },
      },
    ]);
  });

  it("fails a read-only allow with no condition as high", async () => {
    const r = await withTree(
      { "firestore.rules": firestore("    match /items/{id} {\n      allow read;\n    }") },
      checkFirebaseRules,
    );
    assert.equal(r.status, "fail");
    assert.equal(r.severity, "high");
    assert.match(r.detail, /allow read with no condition on \/items\/\{id\}/);
  });
});

describe("checkFirebaseRules: signed-in access", () => {
  it("warns on a signed-in-only rule over a wildcard match, not over a named collection", async () => {
    const wild = await withTree(
      {
        "firestore.rules": firestore(
          "    match /{coll}/{doc} {\n      allow read: if request.auth != null;\n    }",
        ),
      },
      checkFirebaseRules,
    );
    assert.equal(wild.status, "warn");
    assert.equal(wild.severity, "medium");
    assert.match(wild.detail, /signed-in user/);
    assert.deepEqual(wild.findingSources, [
      {
        severity: "medium",
        evidence: {
          status: "located",
          locations: [{ file: "firestore.rules", line: 5, pattern: "firebase-signed-in-wildcard" }],
        },
      },
    ]);
    const named = await withTree(
      {
        "firestore.rules": firestore(
          "    match /invoices/{id} {\n      allow read: if request.auth != null;\n    }",
        ),
      },
      checkFirebaseRules,
    );
    assert.equal(named.status, "pass");
    assert.equal(named.findingSources, undefined);
    assert.match(named.detail, /compared as text/);
  });

  it("reads storage.rules and ignores open rules that are commented out", async () => {
    const storage = [
      "service firebase.storage {",
      "  match /b/{bucket}/o {",
      "    match /{allPaths=**} {",
      "      // allow read, write: if true;",
      "      allow read, write: if request.auth != null;",
      "    }",
      "  }",
      "}",
    ].join("\n");
    const r = await withTree({ "storage.rules": storage }, checkFirebaseRules);
    assert.equal(r.status, "warn");
    assert.match(
      r.detail,
      /storage\.rules:5 allow read, write if request\.auth != null on \/\{allPaths=\*\*\}/,
    );
  });
});

it("retains each located rule in check JSON despite an unread named file", async () => {
  const file = "rules/fixture  file.rules";
  const result = await withTree(
    {
      "firebase.json": JSON.stringify({
        firestore: { rules: file },
        storage: { rules: "rules/absent.rules" },
      }),
      [file]: firestore(
        [
          "    match /{coll}/{doc} {",
          "      allow read:",
          "        if true;",
          "      allow write: if request.auth != null;",
          "    }",
        ].join("\n"),
      ).replaceAll("\n", "\r\n"),
    },
    checkFirebaseRules,
  );
  const row = securityCheckToJson(result);
  assert.equal(row.status, "fail");
  assert.equal(row.severity, "high");
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.evidenceStatus, "partial");
  assert.match(row.detail, /absent\.rules/);
  assert.doesNotMatch(row.detail, /finding source evidence could not be verified/);
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file, line: 5, pattern: "firebase-public-allow" }],
      },
    },
    {
      severity: "medium",
      evidence: {
        status: "located",
        locations: [{ file, line: 7, pattern: "firebase-signed-in-wildcard" }],
      },
    },
  ]);
});

describe("checkFirebaseRules: which files", () => {
  it("skips with a reason when the project has no Firebase rules", async () => {
    const r = await withTree({ "package.json": "{}" }, checkFirebaseRules);
    assert.equal(r.status, "skip");
    assert.equal(r.evidenceStatus, "missing");
    assert.match(r.detail, /no Firebase rules files/);
  });

  it("reads the rules paths firebase.json names, in object and array form", async () => {
    const r = await withTree(
      {
        "firebase.json": JSON.stringify({
          firestore: [{ database: "(default)", rules: "rules/db.rules" }],
          storage: { rules: "rules/files.rules" },
        }),
        "rules/db.rules": firestore("    match /a/{id} {\n      allow write: if true;\n    }"),
        "rules/files.rules":
          "service firebase.storage { match /b/{bucket}/o { allow read: if false; } }",
      },
      checkFirebaseRules,
    );
    assert.equal(r.status, "fail");
    assert.match(r.detail, /in 2 rules files/);
    assert.match(r.detail, /db\.rules:5 allow write if true/);
  });

  it("does not read a named path outside the project and says the scan is incomplete", async () => {
    const r = await withTree(
      {
        "firebase.json": JSON.stringify({ firestore: { rules: "../outside.rules" } }),
        "firestore.rules": firestore("    match /a/{id} {\n      allow read: if false;\n    }"),
      },
      checkFirebaseRules,
    );
    assert.equal(r.status, "warn");
    assert.equal(r.didNotRun, true);
    assert.match(r.detail, /outside the project; not read/);
  });

  it("reports a named file that is missing and a file it could not finish", async () => {
    const r = await withTree(
      {
        "firebase.json": JSON.stringify({ storage: { rules: "gone.rules" } }),
        "firestore.rules": "service cloud.firestore { /* allow read: if true;",
      },
      checkFirebaseRules,
    );
    assert.equal(r.status, "warn");
    assert.equal(r.scanIncomplete, true);
    assert.match(r.detail, /gone\.rules, not found/);
    assert.match(r.detail, /unterminated block comment/);
  });

  it("names each file once", async () => {
    await withTree(
      { "firebase.json": JSON.stringify({ firestore: { rules: "./firestore.rules" } }) },
      async (dir) => {
        const { files } = await locateRulesFiles(dir);
        assert.deepEqual(files, ["firestore.rules", "storage.rules"]);
      },
    );
  });
});

it("keeps an explicitly named default file required even when another file was read", async () => {
  await withTree(
    { "firebase.json": JSON.stringify({ firestore: { rules: "./firestore.rules" } }) },
    async (dir) => {
      const missing = await checkFirebaseRules(dir);
      assert.equal(missing.status, "warn");
      assert.equal(missing.didNotRun, true);
      assert.equal(missing.evidenceStatus, "missing");
      assert.match(missing.detail, /names firestore\.rules, not found/);

      writeFileSync(
        join(dir, "storage.rules"),
        "service firebase.storage { match /b/{bucket}/o { allow read: if false; } }",
      );
      const partial = await checkFirebaseRules(dir);
      assert.equal(partial.status, "warn");
      assert.equal(partial.scanIncomplete, true);
      assert.equal(partial.evidenceStatus, "partial");
      assert.match(partial.detail, /names firestore\.rules, not found/);

      writeFileSync(
        join(dir, "firestore.rules"),
        firestore("    match /a/{id} { allow read: if false; }"),
      );
      const complete = await checkFirebaseRules(dir);
      assert.equal(complete.status, "pass");
      assert.equal(complete.evidenceStatus, "complete-empty");
    },
  );
});

it("reports one source when a declared alias resolves to the same default file", async () => {
  await withTree(
    {
      "firebase.json": '{"firestore":{"rules":"FIRESTORE.rules"}}',
      "firestore.rules": firestore("    match /a/{id} {\n      allow read: if true;\n    }"),
    },
    async (dir) => {
      const row = await checkFirebaseRules(dir);
      const aliasExists = existsSync(join(dir, "FIRESTORE.rules"));
      assert.equal(row.status, "fail");
      assert.equal(row.evidenceStatus, aliasExists ? "complete" : "partial");
      assert.equal(row.findingSources?.length, 1);
      assert.equal(row.expectedLocatedFindingCount, 1);
    },
  );
});

it("reports non-regular config and default rules as unavailable", async () => {
  for (const file of ["firebase.json", "firestore.rules"]) {
    await withTree({}, async (dir) => {
      mkdirSync(join(dir, file));
      const result = await checkFirebaseRules(dir);
      assert.equal(result.status, "warn");
      assert.equal(result.didNotRun, true);
      assert.equal(result.evidenceStatus, "unavailable");
      assert.ok(result.detail.includes(`${file} could not be read`));
    });
  }
});

it("distinguishes malformed Firebase config from no declared scope", async () => {
  for (const input of [Buffer.from([0xc3]), "null", '{"firestore":{"rules":false}}']) {
    const result = await withTree({ "firebase.json": input }, checkFirebaseRules);
    assert.equal(result.status, "warn");
    assert.equal(result.evidenceStatus, "malformed");
    assert.match(result.detail, /firebase\.json/);
  }
  const noScope = await withTree(
    { "firebase.json": '{"hosting":{"public":"www"}}' },
    checkFirebaseRules,
  );
  assert.equal(noScope.status, "skip");
  assert.equal(noScope.evidenceStatus, "missing");
});

it("keeps valid rules declarations alongside a malformed config entry", async () => {
  const result = await withTree(
    {
      "firebase.json": '{"firestore":[null,{"rules":"db.rules"}]}',
      "db.rules": firestore("    match /a/{id} {\n      allow read: if true;\n    }"),
    },
    checkFirebaseRules,
  );
  assert.equal(result.status, "fail");
  assert.equal(result.evidenceStatus, "partial");
  assert.match(result.detail, /firebase\.json has an invalid firestore entry/);
  assert.match(result.detail, /db\.rules:5 allow read if true/);
});

it("keeps a located finding when a peer rules file has invalid UTF-8", async () => {
  const result = await withTree(
    {
      "firestore.rules": firestore("    match /a/{id} {\n      allow read: if true;\n    }"),
      "storage.rules": Buffer.from([0xc3]),
    },
    checkFirebaseRules,
  );
  const row = securityCheckToJson(result);
  assert.equal(row.status, "fail");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.scanIncomplete, true);
  assert.match(row.detail, /storage\.rules is not valid UTF-8/);
  assert.deepEqual(row.findingSources, [
    {
      severity: "high",
      evidence: {
        status: "located",
        locations: [{ file: "firestore.rules", line: 5, pattern: "firebase-public-allow" }],
      },
    },
  ]);
});

it("caps both config and rules inputs", async () => {
  for (const file of ["firebase.json", "storage.rules"]) {
    const result = await withTree(
      { [file]: Buffer.alloc(1024 * 1024 + 1, 0x20) },
      checkFirebaseRules,
    );
    assert.equal(result.status, "warn");
    assert.equal(result.evidenceStatus, "unavailable");
    assert.ok(result.detail.includes(`${file} is larger than 1048576 bytes`));
  }
});

it("does not read configured files through a directory linked outside the project", async () => {
  await withTree({ "firebase.json": '{"firestore":{"rules":"linked/db.rules"}}' }, async (dir) => {
    await withTree(
      { "db.rules": firestore("    match /a/{id} { allow read: if true; }") },
      async (outside) => {
        symlinkSync(
          outside,
          join(dir, "linked"),
          process.platform === "win32" ? "junction" : "dir",
        );
        const row = await checkFirebaseRules(dir);
        assert.equal(row.status, "warn");
        assert.equal(row.evidenceStatus, "unavailable");
        assert.equal(row.findingSources, undefined);
        assert.match(row.detail, /db\.rules could not be read/);
      },
    );
  });
});
