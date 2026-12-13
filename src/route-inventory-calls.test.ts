import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { blankJsComments, callRoutes } from "./route-inventory-calls.js";

const pick = (file: string, text: string) =>
  callRoutes(file, text).map((r) =>
    [r.method, r.path, r.line, r.contextGuards.join("|")].join(" "),
  );

describe("callRoutes: Express", () => {
  const server = [
    'const express = require("express");',
    "const app = express();",
    '// app.get("/commented/:id", h);',
    'app.get("/invoice/:id", (req, res) => res.json({}));',
    "app.use(requireAuth);",
    'app.post("/login", loginLimiter, h);',
    'app.route("/reset").get(show).post(save);',
    'axios.get("/users/:id");',
    'app.get("trust proxy");',
  ].join("\n");

  it("reads verb calls and route chains, skips comments and HTTP clients", () => {
    assert.deepEqual(pick("s.js", server), [
      "GET /invoice/:id 4 ",
      "POST /login 6 use(): requireAuth",
      "GET /reset 7 use(): requireAuth",
      "POST /reset 7 use(): requireAuth",
    ]);
  });

  it("keeps the call's own arguments as the handler text", () => {
    const login = callRoutes("s.js", server).find((r) => r.path === "/login");
    assert.equal(login?.handlerText, '("/login", loginLimiter, h)');
  });

  it("reads nothing from a file that imports no server framework", () => {
    assert.deepEqual(callRoutes("c.js", 'router.get("/admin", h);'), []);
  });

  it("blanks comments but not strings", () => {
    assert.equal(blankJsComments('a("//x") // y\n/* z */b'), 'a("//x")     \n       b');
  });
});

describe("callRoutes: Fastify and Hono", () => {
  it("reads a Fastify route object with a method list", () => {
    const text = [
      'import Fastify from "fastify";',
      "const f = Fastify();",
      'f.route({ method: ["GET", "DELETE"], url: "/files/:fileId", preHandler: [f.authenticate], handler: h });',
    ].join("\n");
    const routes = callRoutes("f.ts", text);
    assert.deepEqual(
      routes.map((r) => `${r.framework} ${r.method} ${r.path}`),
      ["fastify GET /files/:fileId", "fastify DELETE /files/:fileId"],
    );
    assert.match(routes[0].handlerText, /preHandler: \[f\.authenticate\]/);
  });

  it("reads Hono verb calls and the use() before them", () => {
    const text = [
      'import { Hono } from "hono";',
      "const app = new Hono();",
      'app.use("/admin/*", bearerAuth({ token }));',
      'app.get("/admin/users/:id", (c) => c.json({}));',
    ].join("\n");
    assert.deepEqual(pick("h.ts", text), ["GET /admin/users/:id 4 use(): bearerAuth"]);
  });
});

describe("callRoutes: QUERY and Hono on()", () => {
  it("reads Express 5 app.query() and a chained .query()", () => {
    const text = [
      'import express from "express";',
      "const app = express();",
      'app.query("/search", requireAuth, h);',
      'app.route("/items").get(list).query(find);',
      'db.query("/not/a/route");',
    ].join("\n");
    assert.deepEqual(pick("q.js", text), ["QUERY /search 3 ", "GET /items 4 ", "QUERY /items 4 "]);
  });

  it("does not read .query() as a route outside Express", () => {
    const text = ['import { Hono } from "hono";', 'pool.query("/x");'].join("\n");
    assert.deepEqual(pick("h.ts", text), []);
  });

  it("reads Hono app.on() with one method, a method list and a path list", () => {
    const text = [
      'import { Hono } from "hono";',
      "const app = new Hono();",
      'app.use("/api/*", bearerAuth({ token }));',
      "app.on('QUERY', '/search', (c) => c.json({}));",
      "app.on(['GET', 'POST'], '/x', h);",
      "app.on('PURGE', ['/a', '/b'], h);",
    ].join("\n");
    assert.deepEqual(pick("h.ts", text), [
      "QUERY /search 4 use(): bearerAuth",
      "GET /x 5 use(): bearerAuth",
      "POST /x 5 use(): bearerAuth",
      "PURGE /a 6 use(): bearerAuth",
      "PURGE /b 6 use(): bearerAuth",
    ]);
    const search = callRoutes("h.ts", text).find((r) => r.path === "/search");
    assert.equal(search?.handlerText, "('QUERY', '/search', (c) => c.json({}))");
  });

  it("does not read an event emitter's .on() as a route", () => {
    const hono = [
      'import { Hono } from "hono";',
      "const app = new Hono();",
      "stream.on('data', (chunk) => buf.push(chunk));",
      "server.on('request', '/x');",
      "req.on('GET', '/y', h);",
    ].join("\n");
    assert.deepEqual(pick("h.ts", hono), []);
    const express = [
      'const express = require("express");',
      "process.on('SIGTERM', stop);",
      "app.on('mount', (parent) => log(parent));",
      "emitter.on('GET', '/z', h);",
    ].join("\n");
    assert.deepEqual(pick("e.js", express), []);
  });
});

describe("callRoutes: a path built at runtime", () => {
  it("does not state a literal followed by + as the whole path", () => {
    const text = [
      'const express = require("express");',
      "const router = express.Router();",
      "router.get('/downloads' + suffix(), h);",
      "router.post(\"/users\"\n  + '/:id', h);",
      'router.get("/plain", h);',
      'fastify.route({ method: "GET", url: "/files" + ext, handler: h });',
    ].join("\n");
    assert.deepEqual(
      callRoutes("r.js", text).map((r) => `${r.method} ${r.path}`),
      ["GET /downloads${…}", "POST /users${…}", "GET /plain", "GET /files${…}"],
    );
  });

  it("marks a Hono on() path built at runtime", () => {
    const text = ['import { Hono } from "hono";', "app.on('GET', '/v' + n, h);"].join("\n");
    assert.deepEqual(pick("h.ts", text), ["GET /v${…} 2 "]);
  });
});
