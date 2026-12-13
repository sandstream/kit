### Fixed

- **`gate-bash` reads the command behind `rtk`, `chronic` and `unbuffer`, and warns on an unknown
  wrapper in front of an install.** `rtk npm install <pkg>`, `chronic …` and `unbuffer …` passed with
  exit 0 because the gate took the wrapper for the command; they now get the bare command's verdict,
  `curl … | sh` included. Any other first word in front of an install (`npm`/`pnpm`/`yarn`/`bun`
  install or add, `pip`/`pipx`/`uv`, `gem`, `cargo`, `go`, `brew`) or of `curl … | sh` is named in a
  `note:` on stderr; the command is still allowed (owner's choice). Found in kit-research
  `100x-engineer-skill-vs-kit`.
