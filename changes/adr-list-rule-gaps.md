### Fixed

- **`kit adr list` no longer labels an ADR "enforced" when `kit adr check` reports its rule as a
  gap.** A rule whose glob matches no file, or whose glob or regex is invalid, checks nothing, and
  `adr check` reports it as a gap. `adr list` still printed "enforced (1 rule)" for it. The list now
  reads the gate's own findings and prints "1 rule, 1 gap" with the gap's reason under the ADR.
