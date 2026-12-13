### Fixed

- **`kit security routes` no longer states the start of a runtime-built path as the whole path.**
  `router.get("/downloads" + suffix(), h)` was listed as `GET /downloads`, a route the code does not
  register. A path literal followed by `+` is now shown as `/downloads${…}`, the way a template
  literal's runtime part already reads, for verb calls, Fastify `route({ url })` and Hono `on()`.
  Found by the kit-research note on OWASP Noir, measured on Noir's Express fixtures.
