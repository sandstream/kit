### Fixed

- Test temp-directory cleanup on Windows now retries `EPERM`, `EACCES` and `ENOTEMPTY` as well as `EBUSY`. A file a just-exited child or the indexer still held made cleanup hooks fail with `EPERM`, which turned unrelated pull requests red on a Windows shard.
