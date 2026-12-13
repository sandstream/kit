### Fixed

- **`kit triage go` names a release past the cooling period when it holds one.** npm, cargo and gem name the newest version public for the limit; Go named none, because the module proxy's version list carries no times. A module that tags every commit (magpie: 6,333 tags, about 90 a day) then had no way past the hold: `go install …@latest` is always new. kit now finds that release by a binary search over the proxy's `.info` documents (at most 16 lookups, only when the release is held), so `gate-bash`'s refusal names `module@vX.Y.Z` to install instead.
