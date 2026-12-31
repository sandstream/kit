/** NestJS routes by decorator (kit-research semgrep-realvuln-measured-vs-kit). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { nestRoutes } from "./route-inventory-nest.js";

const IMPORT = 'import { Controller, Get } from "@nestjs/common";\n';
const shown = (source: string) =>
  nestRoutes("a.controller.ts", IMPORT + source).map((r) => `${r.method} ${r.path}`);

describe("nestRoutes", () => {
  it("joins the controller's path and the method's, with guards from both", () => {
    const routes = nestRoutes(
      "src/invoices.controller.ts",
      `${IMPORT}
@UseGuards(JwtAuthGuard, new RolesGuard())
@Controller("invoices")
export class InvoicesController {
  @Get()
  list() {
    return [];
  }

  // @Get("old")
  @Roles("admin")
  @Delete(":id")
  @Throttle({ default: { limit: 3 } })
  remove(@Param("id") id: string) {
    return id;
  }
}
`,
    );
    assert.deepEqual(
      routes.map((r) => [r.method, r.path, r.line]),
      [
        ["GET", "/invoices", 6],
        ["DELETE", "/invoices/:id", 13],
      ],
    );
    const onClass = ["controller: JwtAuthGuard", "controller: RolesGuard"];
    assert.deepEqual(routes[0]!.contextGuards, onClass);
    assert.deepEqual(routes[1]!.contextGuards, ["method: Roles", ...onClass]);
    assert.deepEqual(routes[1]!.contextLimiters, ["method: Throttle"]);
    assert.deepEqual(routes[0]!.contextLimiters, []);
  });

  it("reads each form of path, and every controller in a file", () => {
    const source = `
@Controller({ path: "users", version: "1" })
class A {
  @Get(["me", ":id"]) one() {}
}
@UseGuards(AdminGuard)
@Controller()
class B {
  @All("health") any() {}
}
`;
    assert.deepEqual(shown(source), ["GET /users/me", "GET /users/:id", "ANY /health"]);
    assert.deepEqual(
      nestRoutes("a.ts", IMPORT + source).map((r) => r.contextGuards),
      [[], [], ["controller: AdminGuard"]],
    );
  });

  it("reads two controllers whose classes close on their own line", () => {
    const source = (second: string) =>
      `@Controller("a") export class A { @Get("x") a() {} }\n${second}@Controller("b") export class B { @Get("y") b() {} }\n`;
    assert.deepEqual(shown(source("")), ["GET /a/x", "GET /b/y"]);
    const guarded = nestRoutes("a.ts", IMPORT + source("@UseGuards(G)\n"));
    assert.deepEqual(
      guarded.map((r) => r.contextGuards),
      [[], ["controller: G"]],
    );
  });

  it("reads nothing without the NestJS import", () => {
    assert.deepEqual(nestRoutes("a.ts", '@Controller("x") class A { @Get() a() {} }'), []);
  });
});
