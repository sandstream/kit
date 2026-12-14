### Fixed

- **`kit standards` no longer counts kit's own `.kit/` records as duplicated or oversized code.**
  `kit check` writes a JSON record of about 700 lines per run to `.kit/runs/`, and jscpd, scc and
  lizard read every file under the project root except a fixed list of vendored and build
  directories that did not include `.kit`. On a shape-only TypeScript fixture with 8.1%
  duplication, two runs of `kit check` raised the duplication gate to 41.2% (one clone pair
  between two run records) and gave the file-size gate two "files over 600 lines", both run
  records. `.kit` is now excluded from all three tools, and their arguments are built by
  functions a test checks (`src/standards-general-scan.ts`). Found by the kit-research note
  `review-loop-scope-creep-vs-kit` (follow-up 2026-12-14).
