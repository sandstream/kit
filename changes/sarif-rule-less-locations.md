### Fixed

- **A SARIF result without a rule ID keeps its file and line.** `kit ingest` printed only the file
  and reported the location as missing, and `kit scan --sarif` exported no location. A finding that
  several scanners report at one line now exports that line once.
