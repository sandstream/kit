/** Remix and React Router routes (kit-research semgrep-realvuln-measured-vs-kit). */
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";

import { flatRoutePath } from "./route-inventory-remix.js";
import { buildRouteInventory } from "./route-inventory.js";
import { routeTree } from "./route-inventory.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const PACKAGE = JSON.stringify({ devDependencies: { "@react-router/dev": "8.0.0" } });
const PAGE = "export async function loader() {}\nexport default function P() {}\n";
const ACTION = "export const action = async () => {};\n";

describe("Remix and React Router routes", () => {
  let root = "";
  const listed = (files: Record<string, string>) => {
    root = routeTree({ "package.json": PACKAGE, ...files });
    return buildRouteInventory(root).routes.map((r) => `${r.method} ${r.path} ${r.file}`);
  };
  afterEach(() => root && rmTemp(root));

  it("reads a file name as a path", () => {
    const names: Record<string, string> = {
      _index: "/",
      "matters.$id_.edit": "/matters/:id/edit",
      "_app.admin.users": "/admin/users",
      "($lang).about": "/:lang?/about",
      "files.$": "/files/*",
      "sitemap[.]xml": "/sitemap.xml",
    };
    for (const [name, path] of Object.entries(names)) assert.equal(flatRoutePath(name), path);
  });

  it("lists pages, loaders and actions by file name", () => {
    const found = listed({
      "app/routes/matters.$id.tsx": PAGE + ACTION,
      "app/routes/api.users.$userId/route.ts": "export const loader = () => {};\n",
      "app/routes/api.users.$userId/helper.ts": PAGE,
      "app/lib/admin.tsx": PAGE,
    });
    assert.deepEqual(found, [
      "GET /api/users/:userId app/routes/api.users.$userId/route.ts",
      "ACTIONS /matters/:id app/routes/matters.$id.tsx",
      "PAGE /matters/:id app/routes/matters.$id.tsx",
    ]);
  });

  it("takes the paths from app/routes.ts when it declares them", () => {
    const config = `export default [
  route("admin", "routes/shell.tsx", [
    index("routes/home.tsx"),
    route("users/:id", "routes/user.tsx"),
  ]),
  layout("routes/shell.tsx", [...prefix("team", [route(":teamId", "routes/team.tsx")])]),
];
`;
    const modules = ["shell", "home", "user", "team", "matters.$id"].map((m) => [
      `app/routes/${m}.tsx`,
      PAGE,
    ]);
    const found = listed({ "app/routes.ts": config, ...Object.fromEntries(modules) });
    assert.deepEqual(found, [
      "PAGE /admin app/routes/home.tsx",
      "PAGE /admin app/routes/shell.tsx",
      "PAGE /team/:teamId app/routes/team.tsx",
      "PAGE /admin/users/:id app/routes/user.tsx",
    ]);
  });

  it("goes by file name when app/routes.ts calls flatRoutes()", () => {
    const flat = { "app/routes.ts": "export default flatRoutes();\n" };
    assert.deepEqual(listed({ ...flat, "app/routes/admin.tsx": PAGE }), [
      "PAGE /admin app/routes/admin.tsx",
    ]);
  });
});
