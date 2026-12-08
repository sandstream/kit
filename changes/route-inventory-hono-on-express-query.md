### Fixed

- **`kit security routes` now lists Hono `app.on()` routes and Express 5 `app.query()` routes.**
  Hono's `app.on("QUERY", "/search", h)` and `app.on(["GET", "POST"], "/x", h)`, and Express's
  `app.query("/x", h)` and `router.route("/x").query(h)` for the HTTP QUERY method, were dropped from
  the inventory. `on()` is read only in a file that imports Hono and only with an upper-case method,
  so an event emitter's `stream.on("data", cb)` is not a route. `query()` is read only in an Express
  file, and database handles (`db`, `pool`, `knex` and similar) are not read as routers. Found by
  the kit-research note on Cloudflare's search for agents.
