### Security

- **`gate-bash` refuses printing a forge token, as it refuses `gh auth token`.** `printenv GH_TOKEN`,
  `cat ~/.git-credentials` and `git config --get credential.helper` passed with exit 0
  (kit-research `uzi-dark-factory-vs-kit`). Now refused: an env read or `echo` of `GH_TOKEN`,
  `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GITLAB_TOKEN` or
  `CI_JOB_TOKEN`, a `grep` on standard input whose pattern names one, a read of git's credential
  store or the `gh`/`glab` token files, `git credential fill` and `git config` reading
  `credential.*`. Root-cause variants are refused too (kit-research `p2patch-variant-repair-vs-kit`
  measured 10 of 19 passing on this branch): `sed`/`awk` as that filter, inline `node -e`,
  `python3 -c`, `perl -e`, `ruby -e`, `php -r`, `deno eval` or `bun -e` code that prints a token or
  names a token file, `~/.netrc` and `/proc/<pid>/environ`. A bare `env` or `printenv` still passes; ADR-0012 names it and the other reads
  kit does not refuse.
