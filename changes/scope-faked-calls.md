### Added

- **`kit scope` reports a network call replaced by a random pick, and changes undone and
  redone.** A non-test file in the branch's diff that loses a network call (`fetch`, `axios`,
  `http(s).request`, `got`, `undici`, `requests`, `urllib`, Go `http.Get`) and gains a random pick
  from a literal collection is printed as *network call replaced by a random pick in <file> — a
  person should check this is not a stub*. Blocks of lines that a branch commit added, a later one
  removed and an even later one added back are counted per file (first-parent) and shown as a mark
  on that line and as a count, never as a finding: before, a change undone and redone read `1.0×`.
  Both are report only; `[review] flag_faked_calls = true` in `.kit.toml` makes a faked call exit 1.
  The `--json` `notes` state the limits: retry jitter, load balancing and mock servers trip it, and
  it is easy to evade. Git and regexes only, so it applies to every harness. From kit-research
  `human-needs-genie-needs-vs-kit` (F1, F2).
