### Fixed

- The anonymous database access check applies PostgreSQL schema grants and revocations to public tables when `public` appears in a schema list. It preserves commas inside quoted schema names.
