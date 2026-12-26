import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  loadExtensionList,
  parseExtensionList,
  recordHit,
  type ExtensionListDeps,
} from "./editor-extension-records.js";
import { makeZip } from "./release-fixtures.test-support.js";

const OPEN_VSX = "VSCode:https://open-vsx.org";
const osv = (id: string, ecosystem: string, name: string, more: object = {}) => ({
  name: `${id}.json`,
  data: JSON.stringify({ id, affected: [{ package: { ecosystem, name }, ...more }] }),
});
const ranges = (...events: object[]) => [{ type: "ECOSYSTEM", events }];
const ZIP = makeZip([
  osv("MAL-2026-1", "VSCode", "Acme.Tool", { versions: ["1.2.0"] }),
  osv("MAL-2026-2", OPEN_VSX, "acme.scan", {
    versions: ["2.1.0"],
    ranges: ranges({ introduced: "0" }, { fixed: "2.3.0" }),
  }),
  osv("MAL-2026-3", "VSCode", "acme.dark", { ranges: ranges({ introduced: "0" }) }),
]);
const NOW = Date.parse("2026-12-26T12:00:00Z");

function deps(over: Partial<ExtensionListDeps> = {}) {
  const state = { calls: 0, saved: null as string | null };
  const d: ExtensionListDeps = {
    offline: false,
    now: () => NOW,
    fetchZip: async () => {
      state.calls++;
      return ZIP;
    },
    readCache: () => state.saved,
    writeCache: (raw) => {
      state.saved = raw;
    },
    ...over,
  };
  return { d, state };
}

describe("OSV's list of malicious extensions", () => {
  it("reads the registry, the versions and the fixed release, and lower-cases the id", () => {
    assert.deepEqual(parseExtensionList(ZIP), [
      { id: "MAL-2026-1", extension: "acme.tool", registry: "marketplace", versions: ["1.2.0"] },
      {
        id: "MAL-2026-2",
        extension: "acme.scan",
        registry: "open-vsx",
        versions: ["2.1.0"],
        fixed: "2.3.0",
      },
      { id: "MAL-2026-3", extension: "acme.dark", registry: "marketplace", versions: [] },
    ]);
  });

  it("refuses an empty list and a malicious record it cannot read", () => {
    assert.throws(() => parseExtensionList(makeZip([{ name: "x.json", data: "{}" }])), /empty/);
    const odd = makeZip([osv("MAL-2026-4", "VSCode:https://new.example", "acme.x")]);
    assert.throws(() => parseExtensionList(odd), /cannot read/);
  });

  it("matches a named version, every version when none is named, and those before the fix", () => {
    const [tool, scan, dark] = parseExtensionList(ZIP);
    assert.equal(recordHit(tool, "1.2.0"), "listed");
    assert.equal(recordHit(tool, "1.2.1"), null, "a later release of a hijacked extension");
    assert.equal(recordHit(scan, "2.2.0"), "range");
    assert.equal(recordHit(scan, "2.3.0"), null);
    assert.equal(recordHit(dark, "9.9.9"), "listed");
  });

  it("asks once a day, and says the date when only an old list is there", async () => {
    const { d, state } = deps();
    assert.equal((await loadExtensionList(d)).list?.records.length, 3);
    assert.equal((await loadExtensionList(d)).gap, undefined);
    assert.equal(state.calls, 1);
    const later = NOW + 25 * 3_600_000;
    const failing = async () => Promise.reject(new Error("HTTP 503"));
    const old = await loadExtensionList({ ...d, now: () => later, fetchZip: failing });
    assert.match(old.gap ?? "", /could not be read: HTTP 503/);
    assert.equal(old.list?.fetchedAt.slice(0, 10), "2026-12-26");
    const offline = await loadExtensionList({ ...d, now: () => later, offline: true });
    assert.match(offline.gap ?? "", /air gap/);
    assert.equal(state.calls, 1);
  });

  it("does not trust a cache with a record it cannot read", async () => {
    const { d, state } = deps();
    await loadExtensionList(d);
    const doc = JSON.parse(state.saved!) as { records: Record<string, unknown>[] };
    delete doc.records[0].versions; // would read as "every version"
    state.saved = JSON.stringify(doc);
    assert.equal((await loadExtensionList({ ...d, offline: true })).list, null);
  });
});
