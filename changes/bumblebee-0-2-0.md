### Changed

- kit now runs bumblebee v0.2.0 (was v0.1.2). The release ships catalogs in schema 0.2.0 with more known compromises (among them MemTensor, tensorlake and more Mini Shai-Hulud waves). kit reads both record schemas 0.1.0 and 0.2.0, and a report that mixes them counts as incomplete. This replaces the v0.2.1 entry left behind when that bump was reverted: v0.2.1 is still inside its cooling period, and v0.2.0 is not.
