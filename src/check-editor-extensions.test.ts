import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkEditorExtensions } from "./check-editor-extensions.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import type { ExtensionListDeps, ExtensionRecord } from "./editor-extension-records.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NOW = Date.parse("2026-12-26T12:00:00Z");
const RECORDS: ExtensionRecord[] = [
  { id: "MAL-2026-1", extension: "acme.tool", registry: "marketplace", versions: ["1.2.0"] },
  { id: "MAL-2026-2", extension: "acme.scan", registry: "open-vsx", versions: ["2.1.0"] },
];

function listDeps(over: Partial<ExtensionListDeps> = {}): ExtensionListDeps {
  const fetchedAt = new Date(NOW - 1000).toISOString();
  return {
    offline: false,
    now: () => NOW,
    fetchZip: async () => Promise.reject(new Error("no request expected")),
    readCache: () => JSON.stringify({ v: 1, fetchedAt, records: RECORDS }),
    writeCache: () => {},
    ...over,
  };
}

const entry = (id: string, version: string) => ({ identifier: { id }, version });

function home(t: { after(fn: () => void): void }, editors: Record<string, unknown>): string {
  const root = mkdtempSync(join(tmpdir(), "kit-extensions-"));
  t.after(() => rmTemp(root));
  for (const [dir, rows] of Object.entries(editors)) {
    mkdirSync(join(root, dir, "extensions"), { recursive: true });
    const text = typeof rows === "string" ? rows : JSON.stringify(rows);
    writeFileSync(join(root, dir, "extensions", "extensions.json"), text);
  }
  return root;
}

const check = async (root: string, deps = listDeps(), env: NodeJS.ProcessEnv = {}) =>
  (await checkEditorExtensions(deps, root, env)).map(checkFindingEvidence);

describe("kit check: installed editor extensions", () => {
  it("fails on a listed release, whatever case the editor stored", async (t) => {
    const root = home(t, { ".vscode": [entry("Acme.Tool", "1.2.0"), entry("acme.ok", "1.0.0")] });
    const [row] = await check(root);
    assert.equal(row.status, "fail");
    assert.match(row.detail, /acme\.tool 1\.2\.0 in VS Code is listed as malicious \(MAL-2026-1\)/);
    assert.match(row.suggestion ?? "", /uninstall it.*replace every key/);
    assert.equal(row.findingSources?.[0].package?.name, "acme.tool");
  });

  it("warns when the release is listed only for the other registry", async (t) => {
    const [row] = await check(home(t, { ".vscode": [entry("acme.scan", "2.1.0")] }));
    assert.equal(row.status, "warn");
    assert.match(row.detail, /malicious on Open VSX/);
    const [cursor] = await check(home(t, { ".cursor": [entry("acme.scan", "2.1.0")] }));
    assert.equal(cursor.status, "fail");
  });

  it("passes other releases and says that not listed is not safe", async (t) => {
    const root = home(t, {
      ".vscode": [entry("acme.tool", "1.3.0")],
      ".cursor": [entry("acme.ok", "1.0.0")],
    });
    const [row] = await check(root);
    assert.equal(row.status, "pass");
    assert.match(row.detail, /^2 extensions in VS Code, Cursor: none is on OSV's list/);
    assert.match(row.detail, /Not listed does not mean safe/);
  });

  it("never passes what it could not read", async (t) => {
    const broken = home(t, { ".vscode": "{", ".cursor": [entry("acme.ok", "1.0.0")] });
    const [partial] = await check(broken);
    assert.equal(partial.status, "skip");
    assert.match(partial.detail, /not read whole: extensions\.json of VS Code/);
    const root = home(t, { ".vscode": [entry("acme.ok", "1.0.0")] });
    const [airGap] = await check(root, listDeps({ offline: true, readCache: () => null }));
    assert.match(airGap.detail, /not checked: air gap/);
    assert.equal((await check(root, listDeps(), { KIT_ADVISORIES: "0" }))[0].status, "skip");
  });

  it("gives no row and asks nothing without an editor, and reads VSCODE_EXTENSIONS", async (t) => {
    const silent = listDeps({ readCache: () => assert.fail("nothing to compare") });
    assert.deepEqual(await check(home(t, {}), silent), []);
    const root = home(t, { own: [entry("acme.tool", "1.2.0")] });
    const [row] = await check(root, listDeps(), {
      VSCODE_EXTENSIONS: join(root, "own", "extensions"),
    });
    assert.equal(row.status, "fail");
  });
});
