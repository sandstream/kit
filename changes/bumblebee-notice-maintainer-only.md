### Fixed

- **The bumblebee release notice prints only inside a kit source checkout.** Every kit command,
  and every new worktree, told users "bump BUMBLEBEE_VERSION + TARBALL_CHECKSUMS together in
  src/bumblebee.ts", a file only a kit maintainer can edit. The notice now prints when the
  current directory is inside a `sandstream-kit` package that holds `src/bumblebee.ts`, and is
  silent elsewhere. The release check still runs and refreshes the cache that `kit check` reads.
  `src/bumblebee-update.test.ts` covers a kit-source-shaped directory, an ordinary project and
  an installed package.
