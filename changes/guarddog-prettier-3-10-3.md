### Fixed

- **Update the reviewed GuardDog exception for `prettier` to `3.10.3`.** `index.mjs` line 12305
  remains the same Unicode `ID_Start` regex from bundled `@bybrave/json5`, and the only changes
  from `3.10.2` are reordering `DeclareExportDeclaration` (with two Flow comments) and bumping the
  version string. Unblocks the nightly `guarddog-nightly` security sweep (#1855).
