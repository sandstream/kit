### Fixed

- **The cooling-period waiver for a security fix now fires for pip.** `kit triage pip` read an
  advisory's fixed version only from OSV `SEMVER` ranges and matched the package name exactly, but
  OSV files PyPI advisories under `ECOSYSTEM` ranges and may spell the name differently
  (`Example_Pkg` for `example-pkg`). So the first release that fixes an advisory stayed held with
  "<id> names no fixed version" instead of "cooling: waived … source: OSV". The waiver now reads
  `SEMVER` and `ECOSYSTEM` ranges and compares PyPI names as PEP 503 normalises them, through one
  shared reading (`src/osv-first-fixed.ts`) that the scanner-pin waiver already followed and now
  uses too. `GIT` ranges and fixes that are not a plain `x.y.z` still name no fixed version. The
  advisory lines of `kit triage gem` gain the fixed version too, since RubyGems also uses
  `ECOSYSTEM` ranges.
