### Added

- **`kit check` warns when pull request repairs wait for a worker that nobody runs.** The pull
  request follow-up queues a repair as a bot comment, and a worker on a person's computer claims it.
  When no worker is scheduled, nothing said so: on 2026-12-22 this repository had 196 requests and 0
  claims in its newest 600 comments. The row `pull request repairs without a worker` counts, per
  agent, the open pull requests whose request has had no claim for an hour or is marked overdue, and
  says how to start the worker. It also names the alerts that no agent is assigned to, and the label
  or branch prefix that assigns one. It warns and never fails, reads GitHub with the login of the
  other GitHub rows, and appears only in a repository with `.github/actions/pr-follow-up`.
