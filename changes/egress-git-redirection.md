### Fixed

- **`kit gate-egress` no longer reads a redirection as a git remote.** `git pull -q --ff-only 2>&1` was split at the `&` of `2>&1`, `2>` became a remote that git could not resolve, and the gate refused the pull as an unknown host. Redirections (`2>&1`, `> out.txt`, `2>/dev/null`, `&> log`) and their targets are now removed before the command is split. A remote that git cannot resolve is still refused.
