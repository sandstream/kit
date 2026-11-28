import assert from "node:assert/strict";
import { it } from "node:test";
import { airGapScanners, SCANNERS } from "./scanners.js";

it("adds vulnerability database controls only to the offline Trivy filesystem scan", () => {
  const plan = airGapScanners(SCANNERS, true);
  const filesystem = plan.scanners.find(({ id }) => id === "trivy");
  const config = plan.scanners.find(({ id }) => id === "trivy-config");
  assert.ok(filesystem);
  assert.ok(config);
  for (const flag of ["--offline-scan", "--skip-db-update", "--skip-java-db-update"]) {
    assert.ok(filesystem.args.includes(flag), flag);
    assert.ok(!config.args.includes(flag), flag);
  }
  for (const scanner of [filesystem, config]) {
    assert.ok(scanner.args.includes("--skip-check-update"));
  }
  assert.equal(plan.env.TRIVY_SKIP_VERSION_CHECK, "true");
  assert.equal(plan.env.TRIVY_DISABLE_TELEMETRY, "true");
});
