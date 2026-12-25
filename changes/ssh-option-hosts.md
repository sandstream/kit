### Security

- **`kit gate-egress` reads the hosts in ssh's `-o` options.** `ssh -o HostName=other.example ok.example`
  connects to `other.example`, and the gate saw only `ok.example`, so an off-scope host passed beside
  one in scope. `ProxyJump` and `ProxyCommand` are read too, for `ssh`, `scp` and `sftp`. The same
  settings in an ssh config file are not read (`src/broker/ssh-options.ts`).
