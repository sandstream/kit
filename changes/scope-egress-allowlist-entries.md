### Fixed

- **`kit profile sign` refuses a `[scope].egress` or `[scope].sign` entry that is not a host or a
  `.suffix`.** The scope is an allowlist with no deny syntax, but `!host` and `-host` entries were
  signed without complaint and then ignored, so curl and WebFetch to that host still passed
  `gate-egress` on Claude Code and Codex while the person who wrote them believed the host was
  blocked. The schema now takes only entries the egress matcher can match and says why: to block a
  host, remove it (and any `.suffix` covering it) from the list and re-sign. A profile signed with
  such an entry by an older kit no longer loads, so `gate-egress` denies (fail-closed) until it is
  fixed; `kit doctor` names the entry. Found by measuring the scope against an incident blocklist.
