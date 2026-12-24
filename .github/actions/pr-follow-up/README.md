# Follow pull requests

The observer in GitHub checks open pull requests after CI, after pushes to main and every 15 minutes.
It can detect conflicts even when GitHub cannot start a pull request workflow.
A separate worker runs an agent. The observer has no agent credentials.
A maintainer decides when to merge.

## Choose a worker

Use one label to assign a worker. For example, use `kit:agy` when Antigravity takes over a Codex branch.
A label overrides a line in the PR description. The description overrides the branch prefix.

| Agent | Label | Line in the description | Branch prefix |
| --- | --- | --- | --- |
| Codex | `kit:codex` | `<!-- kit-agent: codex -->` | `codex/` |
| Claude Code | `kit:claude` | `<!-- kit-agent: claude -->` | `claude/` |
| Antigravity | `kit:agy` | `<!-- kit-agent: agy -->` | `agy/` or `antigravity/` |

Use `kit:off` to pause a PR. Remove the label to resume.
The observer skips drafts, forks and branches that target a secondary branch.
It accepts PRs from owners, members and collaborators.
For an unassigned failure, the observer asks the author to select one agent.
It queues no repair when every failed check also failed on the default branch: an agent cannot fix main from the PR branch.
An incomplete check list on either side counts as the PR's own failure.

## Run on a trusted host

Use a separate checkout of the default branch and one account context for each worker.
Use a cloud host for repairs while the local computer sleeps.
Install Node.js 22 or later, Git, the GitHub CLI and the selected agent CLI.
Sign in to GitHub as the PR author and to the agent in the correct work context.
The host needs permission to read checks, write PR comments and push to the PR branch.
Keep the usual agent sandbox, account checks and repository gates active.
On hosts with `ctx`, start the worker in the project context. The worker checks the selected account before each claim.

Preview the observer from the root of this repository. This command only reads GitHub data.

```sh
node .github/actions/pr-follow-up/follow-up.mjs preview sandstream/kit
```

Nothing runs a worker until a person schedules one. At the root of your clone, preview it, then install it:

```sh
kit pr-worker install codex agy --dry-run
kit pr-worker install codex agy
kit pr-worker status
kit pr-worker remove codex agy
```

The command makes a separate checkout of the default branch for each worker and updates it before each run.
It runs every five minutes, one run at a time, and keeps a private log. Each run starts at most one repair.
It wires kit's gates for the agent there, and a run without them starts nothing and claims nothing.
A Codex worker also needs your trust answer in Codex. `status` says what is missing.
Codex only edits files, without network or write access to `.git`. The script checks, commits and pushes for it.
See [how Codex repairs are checked](../../../docs/PR_WORKER.md) and `checks.json`, which names what runs here and what CI does.
Add `claude` only when no Claude cloud session watches the same pull requests. Otherwise both push to one branch.

To schedule a worker another way, run this every five minutes, one run at a time per worker.
Set the trusted checkout as the working directory and keep its logs private.

```sh
node .github/actions/pr-follow-up/follow-up.mjs work sandstream/kit agy
```

Codex repairs need the folders and the kit that `kit pr-worker` sets up, and stop without them.

A worker checks the current PR, agent, head and base before it starts a new session.
It checks the result on GitHub after the session ends.
The first claim from the author wins. An abandoned claim expires after one hour.
After an hour without a claim, run `kit pr-worker status` and check the account.
`kit check` warns about unclaimed repairs in the row `pull request repairs without a worker`.
The observer counts claims across pushes. Three unsuccessful attempts require a human decision.
Push a correction after that notice to start a new cycle. Green checks reset the count.
A closed or merged PR leaves the queue.

## Use in another repository

Copy the workflow and action directory from a reviewed kit revision into the default branch.
Set the push branch and workflow names to match the repository. Keep the default-branch guard.
Use the same repository name for the preview and worker commands.
Run **PR follow-up** from the Actions tab to check the configuration.
Only the observer can issue a repair request. It uses the GitHub Actions bot identity.
Keep the command files on the trusted default branch. Never run the worker from a PR checkout.
