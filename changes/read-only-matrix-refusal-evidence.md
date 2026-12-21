### Changed

- **The read-only dispatch matrix now names the command that lost its refusal record, with its stderr.**
  It used to compare the whole audit log once, at the end. When Windows shard 7/8 lost
  `agent-config`'s `read-only-mode-refusal` record, the child had printed
  `[kit] audit-log append failed: <cause>` and the matrix threw that away. Each command is now
  checked on its own (the log must gain exactly one record for its operation), and a miss reports
  the command, its exit code, its wall time and the tail of its stderr.
