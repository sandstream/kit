### Fixed

- **`kit monkey-test` on a desktop app no longer loses an eval answer the app is still writing.**
  The documented hook writes `out.txt` in place (`std::fs::write`: create or truncate, then write).
  The driver read an empty or half-written file as a stale answer and deleted it, so the app's
  write went to the deleted file, and the command reported `no answer within … ms`. Text that
  could still become the current answer is now waited for. An answer that does not parse is
  reported as unreadable only once it has stayed the same for 500 ms. Found as a Linux CI flake in
  `eval maps a thrown body to an error result`.
