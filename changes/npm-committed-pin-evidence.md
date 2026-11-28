### Fixed

- Check committed npm lockfile records before counting dependency ranges as pinned. A staged lockfile, an incomplete lockfile, or a changed checkout now leaves those ranges unpinned.
