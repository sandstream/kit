import assert from "node:assert/strict";
import { it } from "node:test";
import {
  confirmTrivyNpmLine,
  trivyNpmFindingClaim,
  trivyNpmInventoryLines,
} from "./trivy-npm-source.js";

const file = "nested/package-lock.json";
const key = JSON.stringify(["fixture-package", "1.0.0"]);
const finding = {
  PkgID: "fixture-id",
  PkgName: "fixture-package",
  InstalledVersion: "1.0.0",
};
const observed = {
  ID: finding.PkgID,
  Name: finding.PkgName,
  Version: finding.InstalledVersion,
  FilePath: file,
  Locations: [{ StartLine: 7 }],
};

it("confirms the native npm package line only against the exact local package declaration", () => {
  const result = { Target: file, Packages: [observed] };
  const claim = trivyNpmFindingClaim(finding, result, trivyNpmInventoryLines(result));
  assert.deepEqual(claim, { file, key, inventoryLine: 7 });
  assert.equal(
    confirmTrivyNpmLine(claim, (path) => {
      assert.equal(path, file);
      return new Map([[key, 7]]);
    }),
    7,
  );
  assert.equal(
    confirmTrivyNpmLine(claim, () => new Map([[key, 2]])),
    undefined,
  );
  assert.equal(
    confirmTrivyNpmLine(claim, () => undefined),
    undefined,
  );
});

it("rejects mismatching files, native package IDs, duplicate occurrences and line conflicts", () => {
  const result = { Target: file, Packages: [observed] };
  const duplicate = { ...result, Packages: [observed, observed] };
  for (const claim of [
    trivyNpmFindingClaim(
      { ...finding, PkgPath: "package-lock.json" },
      result,
      trivyNpmInventoryLines(result),
    ),
    trivyNpmFindingClaim({ ...finding, PkgID: "other" }, result, trivyNpmInventoryLines(result)),
    trivyNpmFindingClaim({ ...finding, StartLine: 2 }, result, trivyNpmInventoryLines(result)),
    trivyNpmFindingClaim(finding, duplicate, trivyNpmInventoryLines(duplicate)),
  ]) {
    assert.equal(
      confirmTrivyNpmLine(claim, () => new Map([[key, 7]])),
      undefined,
    );
  }
});
