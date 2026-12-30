### Fixed

- A single bare install directly `&&`-chained after one absolute literal `cd` (`git status; cd /abs/repo && npm ci`) is now checked only against that target folder, since the install cannot execute in the starting folder if `cd` fails. Semicolon-chained `cd`, relative `cd`, and loops remain checked across every reachable folder.
