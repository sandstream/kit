### Security

- `gate-bash` refuses commands that move value, a new class of actions that leave the machine
  (ADR-0012 class 6): sending or signing with a wallet through `cast`, `forge … --broadcast`,
  `solana`, `spl-token`, `privy-agent-wallet` or Privy's wallet RPC endpoint. Reads
  (`cast call`, `solana balance`, `solana address`) and a transaction to a node named on this machine pass.
- `gate-bash` refuses printing a wallet key: `~/.config/solana/id.json`, `~/.foundry/keystores/*` and
  `~/.privy/session.json` (also as an upload, and in a harness's own read tool where it reaches the gate), and a
  variable named like a key (`echo $PRIVATE_KEY`, `printenv DEPLOYER_PRIVATE_KEY`). Handing the key to
  the tool that uses it passes. Each passed with exit 0 before (kit-research
  `privy-agent-wallets-vs-kit`).
