### Fixed

- The GitLab and Bitbucket CI templates ran `kit check --security`, a flag kit does not accept, so their supply-chain and nightly jobs failed with "unknown flag" on every run. They now run `kit check --category security`. A test checks every `kit` call in the shipped templates against the flags each command accepts.
