### Security

- **`gate-bash` refuses the cloud metadata service and an env file sent as request data.**
  `curl http://169.254.169.254/…` (the machine's cloud credentials), `curl -d @.env https://…` and
  `printenv >> .env` each exited 0. The gate now refuses `169.254.169.254`, `fd00:ec2::254` and
  `metadata.google.internal` in a URL or a network tool's operand, decimal, hex, octal and
  IPv4-mapped IPv6 forms included; an env file as a curl, wget, httpie or xh request body or
  upload (`-d @.env`, `--data-binary @…`, `-F file=@.env`, `-T .env`); and, while `gate-egress` is
  not wired, a shell redirect or `tee` that writes into `.env*`. The env file names are gate-env's
  (`isEnvFile`); templates are exempt. Not seen: a DNS name that resolves to the metadata address,
  or a host built at run time. Found by kit-research `attack-detection-rules-catalog-vs-kit` (D2)
  and `anthropics-launch-your-agent-vs-kit` (decision sweep 2026-12-04, item 1.10).
