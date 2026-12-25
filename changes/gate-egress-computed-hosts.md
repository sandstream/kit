### Changed

- **`kit gate-egress` denies a target whose host the shell computes.** `curl "$URL"`,
  `nc $(cat h) 443` and `nslookup $(cat .env).other.example` passed, because the gate found no host in
  them. No signed scope can cover such a target, so the gate now asks for the host to be written out.
  A variable in the path, port, user name or an option's value is fine
  (`src/broker/computed-hosts.ts`). Target files (`nmap -iL`) and programs that open their own
  sockets still pass.

### Fixed

- **`kit gate-egress` no longer reads a redirect's file as a host.** `curl https://ok.example > out.txt`
  was denied for the host `out.txt`. A URL with a computed port (`https://ok.example:$PORT/`) is now
  checked by its host instead of passing unread.
