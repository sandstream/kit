### Fixed

- The plugin audit no longer reads a Claude Code plugin installed only for another project (scope `local` or `project`). Such a plugin with no user-scope install made kit read every cached version of it, and report its files in every project, although Claude Code did not load it there.
