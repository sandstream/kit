### Fixed

- `skillFolderRefusal` now defers to `withVariables` expansions when a destination uses only plain, slash-free `for` loop variables with no reassignment (for example `for f in a.png b.png; do cp $f /tmp/$f; done`), while keeping traversals, reassignments, and conditional assignments refused.
