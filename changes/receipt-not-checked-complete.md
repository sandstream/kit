### Fixed

- The review receipt's list of what was not checked now includes what it left out: CI checks that were cancelled or timed out, local checks that did not run, and agents whose gate is unproved beside one that is proved.
- It reads the platform from each job in the workflow files and not from the check's name, so a Linux job with "windows" in its name no longer counts as a Windows run. When the files do not settle it, the receipt says so.
- An approval that the same person later withdrew no longer counts as a human review.
- The readable receipt page says first when the review was interrupted or when only kit's own gate ran.
