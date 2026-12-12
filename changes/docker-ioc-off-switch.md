### Fixed

- **`KIT_DOCKER_IOC=0` turns off the Docker image IOC check, and kit then starts no `docker` process.**
  The check runs `docker image ls` and `docker info` within 15 s. On a busy Windows machine the
  Docker CLI alone can use all of it, even when the daemon pipe does not exist, so the same tree
  could pass in one `kit check` and report an incomplete scan in the next. kit's test runner and
  CLI fixtures now set it. On the Windows CI runner the slow `docker` call made `kit ci --json`
  hit its test timeout mid-report, made two `kit_check` runs disagree on their counts, and lined
  up with `EBUSY` on fixture directories removed right after a run that took the full 15 s.
