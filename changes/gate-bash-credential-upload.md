### Fixed

- `gate-bash` refuses a credential store sent as a request body or upload, as it already refused
  an env file: `curl -T ~/.git-credentials`, `curl -d @$HOME/.git-credentials`,
  `wget --post-file ~/.git-credentials`, `curl -F f=@~/.config/gh/hosts.yml`, `~/.netrc`, and SSH
  private keys (`~/.ssh/id_*`, not `.pub`). `cat ~/.git-credentials` was refused, but these passed
  with exit 0 (kit-research `forge-datalog-runtime-monitor-vs-kit`).
