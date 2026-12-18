### Security

- **`gate-bash` refuses a git command that sends the repository to a host other than origin's.**
  `git push <url>`, a push to a remote on another host, `git remote add|set-url`, and
  `git config` / `git -c` setting `remote.<n>.url|pushurl` or `url.<base>.insteadOf|pushInsteadOf`
  to another host each passed with exit 0 (kit-research `uzi-dark-factory-vs-kit`). Origin's host
  is read from git's config files under the command's directory, without running git; a host in
  the signed `[scope].egress` passes, and in a repository with no origin the first
  `git remote add origin <url>` passes. ADR-0012 names the line and its limits.
