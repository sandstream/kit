import assert from "node:assert/strict";
import { it } from "node:test";
import { osvSbomComponentLines } from "./scan-osv-sbom-lines.js";

const purlKey = (ecosystem: string, name: string, version: string) =>
  JSON.stringify([ecosystem, name, version]);

const component = (purl: string) => ({ type: "library", name: "fixture", purl });
const report = (components: unknown[]) =>
  Buffer.from(
    JSON.stringify({ bomFormat: "CycloneDX", components }, null, 2).replaceAll("\n", "\r\n"),
  );

it("distinguishes Maven groups and cites a unique nested component's opening line", () => {
  const decoy = component("pkg:maven/org.fixture.other/example@1.0");
  const actual = component("pkg:maven/org.fixture/example@1.0");
  const npm = component("pkg:npm/%40fixture/nested@2.0.0");
  const bytes = report([{ ...decoy, components: [actual, npm] }]);
  assert.deepEqual(
    osvSbomComponentLines(bytes),
    new Map([
      [purlKey("Maven", "org.fixture.other:example", "1.0"), 4],
      [purlKey("Maven", "org.fixture:example", "1.0"), 9],
      [purlKey("npm", "@fixture/nested", "2.0.0"), 14],
    ]),
  );
});

it("withholds a tuple repeated at a different depth, even with a different package URL spelling", () => {
  const top = component("pkg:npm/shared@1.0.0");
  const duplicate = component(
    "pkg://NPM/shared@1.0.0?repository_url=https%3A%2F%2Fexample.invalid",
  );
  const unrelated = component("pkg:npm/independent@1.0.0");
  const bytes = report([top, { ...unrelated, components: [duplicate] }]);
  assert.equal(osvSbomComponentLines(bytes)?.has(purlKey("npm", "shared", "1.0.0")), false);
  assert.equal(osvSbomComponentLines(bytes)?.has(purlKey("npm", "independent", "1.0.0")), true);
});

it("withholds positions when JSON keys can select a different component under the scanner parser", () => {
  const input = [
    '{"bomFormat":"CycloneDX","components":[],"components":[{"purl":"pkg:npm/a@1"}]}',
    '{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/a@1","PURL":"pkg:npm/b@1"}]}',
    '{"bomFormat":"CycloneDX","Components":[{"purl":"pkg:npm/a@1"}],"components":[]}',
  ];
  for (const value of input) assert.equal(osvSbomComponentLines(Buffer.from(value)), undefined);
  assert.equal(osvSbomComponentLines(Buffer.from([0xff, 0xfe, 0x00])), undefined);
});

it("uses the same decoded input to read a UTF-8 BOM and locate its component", () => {
  const bytes = Buffer.concat([
    Buffer.from([0xef, 0xbb, 0xbf]),
    report([component("pkg:npm/leaf@1")]),
  ]);
  assert.equal(osvSbomComponentLines(bytes)?.get(purlKey("npm", "leaf", "1")), 4);
});
