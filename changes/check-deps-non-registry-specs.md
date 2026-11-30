### Fixed

- **`kit triage check-deps` reads a dependency's spec, not only its key.** It asked for a triage
  of the key, so `"lite": "npm:express"` was cleared by a receipt for an unrelated registry package
  called `lite`, and `"x": "github:o/r"` or a URL tarball by a receipt for one called `x`: four of
  four such entries passed the commit gate on namesake receipts. An alias now needs a receipt for
  the package it names, and a git, URL or `owner/repo` spec fails with "no registry triage", as the
  install gate already refuses those specs. Local specs (`file:`, `link:`, `workspace:`) are
  unchanged. Found while measuring vendored, agent-written rewrites of dependencies.
