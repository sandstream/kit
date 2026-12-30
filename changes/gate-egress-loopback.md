### Changed

- `gate-egress` now allows loopback targets (`127.0.0.1`, `localhost`, `::1`, `[::1]`) unless a tunnel or proxy (`ngrok`, `cloudflared`, `socat`, `localtunnel`, `lt`, `bore`, `chisel`, `frpc`, or `ssh -L/-R/-D`) is started in the same command.
