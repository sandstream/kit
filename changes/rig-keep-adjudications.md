### Fixed

- **`kit rig adjudicate` keeps every adjudication instead of overwriting the last one.** Each
  adjudication is now written once, with `wx`, to `.kit/rig/<input-id>/results/<time>-<receipt
  digest>.json`; `result.json` stays as a copy of the latest for its readers. `kit rig report`
  lists every kept adjudication and names each run and target whose outcome a later adjudication
  of the same input changed, with both times. Before, a re-adjudication silently replaced the
  earlier verdict while the findings it rested on were write-once. Receipts and their signing are
  unchanged (ADR-0007: kit owns the receipts, never the judgement). Found by the kit-research note
  `anchor-closed-learning-loop-vs-kit`.
