### Changed

- **ADR-0012 is accepted: an action that leaves the machine or the repository is a gated action.** It
  gains class 6, moving value (sending a transaction, signing with a wallet, reading a wallet key), and
  counts a mobile store submission as publishing and a production over-the-air update as a production
  deploy. Accepting it changes no gate. Its list of what kit does not enforce now names every shape
  measured open on 2026-12-21: wallets, store submissions, long-lived cloud keys, cloud owner grants,
  writes to administrative web services, agent-to-agent rooms and connection-string hosts.
