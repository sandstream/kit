### Added

- **`kit check` row `tracked binaries`, and `kit triage clone` warns on a committed executable.**
  The row lists each tracked executable, compiled file or archive, found by its first bytes,
  that `[[scan.binary_allow]]` in `.kit.toml` does not accept with its git blob id (so a changed
  file is listed again). A reviewer cannot read a binary in a diff; the xz backdoor hid its payload
  in committed test files. With ClamAV installed, up to 10 of them are scanned, and a hit fails the
  row. `kit triage clone` warns on each tracked executable or compiled file and ignores the clone's
  own `.kit.toml`.
