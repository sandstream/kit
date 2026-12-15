### Fixed

- **`kit triage skill` no longer reads the last word of a sentence as an unpinned package.** A Python docstring that said "in the npx cache:" or "sat in the npx cache." gave a warning that `npx cache:` runs the newest published version. A word that ends in `.`, `:`, `;`, `!` or `?` is now prose, as a word that ends in a comma already was: no npm or PyPI name ends in one of them.
