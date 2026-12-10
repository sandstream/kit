### Fixed

- **The standards suppression ratchet now counts `oxlint-disable` comments.**
  `SUPPRESSION_MARKERS` tracked 22 suppression families (`eslint-disable`, `biome-ignore`,
  `deno-lint-ignore`, `@ts-ignore`, `# noqa`, and others) but omitted `oxlint-disable`,
  `oxlint-disable-line`, and `oxlint-disable-next-line`, so repositories using Oxlint reported
  no suppression comments when a check was disabled inline. Found in the kit-research note on
  Factory's non-slop code factory (`dmmulroy/anti-slop`).
