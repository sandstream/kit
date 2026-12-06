### Security

- **Only a person may lift the test-growth cap: a `Test-Growth:` reason counts only in a commit
  signed by a key in `.github/kit-human-signers`.** Any agent could write the trailer itself and
  pass the cap. `scripts/test-growth.mjs` now verifies each commit that carries a reason with
  `git verify-commit` against that allowed-signers file as the base branch holds it, locally, with
  no network and no GitHub web-flow key. SSH signatures only. A reason in an unsigned commit, or in
  one signed by an unlisted key, is named and ignored, and with no key listed the failure says how
  to add one. The file ships with no key, so until the owner lists theirs no reason counts.
  ADR-0013 (proposed) names this as its first concrete mechanism. Found in kit-research
  `review-loop-scope-creep-vs-kit` (G4).
