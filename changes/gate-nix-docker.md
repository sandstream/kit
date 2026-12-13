### Added

- **`gate-bash` reads Nix installs, and names container images that have no digest.** `nix profile
  install|add`, `nix run`, `nix shell`, `nix develop` and `nix-env -i` from a GitHub flake
  (`github:owner/repo`, a github.com git or archive URL) are triaged as that repository, like
  `skills add owner/repo`; a source kit cannot read (another host, a flake registry name other
  than `nixpkgs`, `--expr`) is refused with the next step; nixpkgs is allowed with a note.
  `docker|podman run|create|pull` of an image without an `@sha256:` digest is allowed with a note
  suggesting a digest pin, never refused. Before, all of these exited 0 with no output
  (kit-research `magpie-vs-kit`).
