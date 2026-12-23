### Changed

- The rules block `kit agent-config` writes now tells the agent "never write a secret value into `.env*` yourself". It said "never plaintext in `.env*`", which `kit secrets` contradicted, since that command writes `.env.local`. Run `kit agent-config` to refresh a block already in a project.
