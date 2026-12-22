### Security

- **`gate-bash` and `gate-egress` refuse a command longer than 100,000 characters.** Each reader stopped
  at that length and reported nothing found, so a command padded past it passed almost every rule, for
  example a force push. It now counts as a command kit cannot read. An agent writes the long text to a
  file with its file tool and runs a short command instead.
