### Fixed

- **A failed external anchor command says why.** kit only said "External anchor command failed." It now
  names the step: a nonzero exit status, a timeout, a command that did not read its request, and so on.
  What the command itself wrote is still never shown.
