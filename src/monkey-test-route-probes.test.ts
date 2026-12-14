import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { buildRouteInventory } from "./route-inventory.js";
import { detectMonkeyRequirements } from "./monkey-test-requirements.js";
import {
  concreteProbePath,
  probeUnauthenticatedRoutes,
  unauthProbeTargets,
} from "./monkey-test-route-probes.js";

describe("monkey-test route-inventory authz integration", () => {
  it("auto-requires auth roles when buildRouteInventory finds an admin or auth-flow route", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-mt-routes-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "demo", dependencies: {} }));
    writeFileSync(
      join(dir, "src", "server.ts"),
      `import express from "express";\nconst app = express();\napp.get("/admin/users", (_req, res) => res.json([]));\n`,
    );
    const reqs = await detectMonkeyRequirements(dir);
    assert.equal(reqs.roles.required, true);
    assert.match(reqs.roles.reason, /admin\/auth-flow route/);
  });

  it("substitutes dynamic route params and skips mutating or runtime-partial routes", () => {
    assert.equal(concreteProbePath("/api/orders/:id"), "/api/orders/kit-probe-1");
    assert.equal(concreteProbePath("/admin/[tenantId]/users"), "/admin/kit-probe-1/users");
    assert.equal(concreteProbePath("/api/<dynamic>/x"), null);
  });

  it("probes local admin and id-param routes unauthenticated and flags HTTP 2xx exposures", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-mt-probe-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "src", "routes.ts"),
      [
        `import express from "express";`,
        `const app = express();`,
        `app.get("/admin/users", (_req, res) => res.json([{ id: 1 }]));`,
        `app.get("/admin/guarded", (_req, res) => res.status(401).end());`,
        `app.get("/api/orders/:id", (_req, res) => res.json({ order: 1 }));`,
        `app.delete("/admin/wipe", (_req, res) => res.status(200).end());`,
      ].join("\n"),
    );

    const inventory = buildRouteInventory(dir);
    const targets = unauthProbeTargets(inventory);
    assert.deepEqual(
      targets.map((x) => x.probePath),
      ["/admin/users", "/admin/guarded", "/api/orders/kit-probe-1"],
    );

    const server = createServer((req, res) => {
      if (req.url === "/admin/users") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify([{ id: 1 }]));
      } else if (req.url === "/admin/guarded") {
        res.writeHead(401);
        res.end("unauthorized");
      } else if (req.url === "/api/orders/kit-probe-1") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ order: 1 }));
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    t.after(() => server.close());
    const { port } = server.address() as AddressInfo;

    const result = await probeUnauthenticatedRoutes(`http://127.0.0.1:${port}`, inventory);
    assert.equal(result.probed, 3);
    assert.equal(result.findings.length, 2);
    assert.ok(
      result.findings.some(
        (f) => f.severity === "high" && f.area === "authz" && f.route === "/admin/users",
      ),
    );
    assert.ok(
      result.findings.some(
        (f) =>
          f.severity === "medium" && f.area === "authz" && f.route === "/api/orders/kit-probe-1",
      ),
    );
  });
});
