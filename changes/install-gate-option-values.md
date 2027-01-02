### Fixed

- **The install gate no longer reads an option's value as a package.** `pnpm install --filter web`,
  `npm ci --workspace web` and `yarn install --network-timeout 100000` were refused because the value
  after the option was looked up as a package name. For npm, pnpm and yarn the value now belongs to
  its option, and a package next to it is still checked. `pnpm dlx --filter web <package>` had the
  opposite fault: kit checked `web` and not the package that runs. It now checks the package.
