### Fixed

- `gate-bash` refuses reading a home credential store as it refuses reading a forge-token file:
  SSH private keys (`~/.ssh/id_*` without `.pub`, `*.pem` and `*.key` under `~/.ssh`, a glob there
  that does not end in `.pub`), `~/.aws/credentials`, GnuPG private keys, gcloud's credential
  files, the Azure CLI token caches and `~/.kube/config`. `cat ~/.ssh/id_ed25519`,
  `cat ~/.aws/credentials`, a `cp`/`scp`/`base64` of either, `< ~/.aws/credentials` and inline
  interpreter code that opens one passed with exit 0. Using the key (`ssh -i ~/.ssh/id_ed25519 host`)
  and the public neighbours (`~/.ssh/id_ed25519.pub`, `~/.ssh/config`, `~/.aws/config`) still pass.
  The upload check refuses sending these files too (`curl -T ~/.aws/credentials …`), and a read
  tool that reaches `gate-bash` (Claude Code `Read`, Gemini CLI `read_file`/`read_many_files`, Cline
  `read_file`) is refused on the same files.
