### Security

- **`kit gate-bash` refuses to delete, archive or transfer a GitHub repository, and to delete a
  release.** `gh repo delete o/r --yes` passed, while a merge or a changed secret was refused. The same
  requests through `gh api` are refused too, and so is deleting the `main` or `master` ref. An agent can
  still delete its own topic branch. Not read: other forges' CLIs (`glab`) and curl requests to the
  GitHub API (`src/gh-token-actions.ts`).
