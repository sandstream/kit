### Fixed

- **`kit security routes` lists the routes that send or check a sign-in code**: `otp`, `totp`, `2fa`,
  `mfa`, `magic-link`, `verify-code` and the like, and a path that ends in `/verify`. Only login,
  signup and password routes were listed, so the route where a six-digit code can be guessed was
  missing from the list of routes to check for a rate limiter.
