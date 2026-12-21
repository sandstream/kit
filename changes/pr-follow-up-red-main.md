### Fixed

- The PR follow-up observer no longer queues an agent repair when every failed check on a pull request also failed on the default branch. On 2026-12-18 it queued repairs on four PRs whose only red checks were main's (a bumblebee catalog age), which no change on the PR branch can fix. A check list it cannot read in full still counts as the PR's own failure.
