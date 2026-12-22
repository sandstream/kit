### Added

- An ADR can name its owner in frontmatter: `owner: keys`, `owner: [review, platform]` or `owner: person` (ADR-0014 step 2). In a repository with `contracts/areas.json`, `kit adr check` fails an accepted ADR that names no owner, or an owner that is neither an area key nor `person`. A repository without an area list is not asked. `kit adr list` prints the owner. kit's own 14 ADRs now name theirs.
