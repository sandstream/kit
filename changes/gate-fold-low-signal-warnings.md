### Changed

- **The install gate folds low-signal warnings into one line per kind.** On an install that passes,
  "no declared license" and "possibly abandoned" now print last as
  one `note: <kind>: <packages>` line per kind, after the warnings that can change a decision
  (cooling, a single maintainer, a very new package, an unclaimed `npx` bin name). Every package is
  still named. `KIT_GATE_VERBOSE=1` prints every warning in full, as before. `kit triage` and
  `kit install` are unchanged. From kit-research `agentic-coding-attention-cost-vs-kit`: in one
  batch, 3 of 5 gate notices were of these kinds and 1 needed a person.
