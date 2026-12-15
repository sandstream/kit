### Changed

- The review gate (the App and `kit review gate`) approves a pull request that repairs a red default branch instead of holding it for a person: every check on its head is green, the head is not behind main, and each check that is red on main ran and succeeded on it, so the merge produces a green main. A skipped run does not count, a head that is behind main is still held, and protected paths, wide modules and the size limit still go to the owner. Before, the fix for a red main waited for a person only because main was red.
