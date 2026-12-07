### Added

- **`kit triage skill <dir>` prints an image ledger: the container images a skill can pull, and how each is pinned.**
  It reads `image:` lines in the skill's compose files, `docker run|pull|create` arguments in its
  scripts and image references in its lock and manifest files, as text only. Each reference is
  digest-pinned, tag only, `latest` or no tag, or a variable. One warning names the `latest` or
  untagged images and one the tag-only images, each scored as one warning, as an unpinned package
  runner is. When the repository that holds the skill signs images in the same namespace with
  `cosign sign`, and the skill neither verifies nor pins them by digest, one line says "signed at
  publish, not verified at pull". Found in kit-research `cybedefend-vs-kit`: a skill pulled 14
  tag-only images whose publisher signs 6 of them, and skill triage read none of it.
