### Added

- **`kit triage prompt` lists Nix and container installs as asks.** `nix profile install|add`,
  `nix run`, `nix shell`, `nix develop` and `nix-env -i` name each flake (marked unpinned unless a
  40-hex rev pins it; a GitHub flake points at `kit triage repo owner/repo`), and `docker|podman
  run|create|pull` names the image (unpinned without an `@sha256:` digest, with `kit triage docker
  <image>`). Before, a README that installed by Nix or Docker listed none of it (kit-research
  `magpie-vs-kit`).
