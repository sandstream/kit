### Fixed

- **`kit gate-egress` no longer reads a redirection as a git remote.** `git pull -q --ff-only 2>&1` was split at the `&` of `2>&1`, `2>` became a remote that git could not resolve, and the gate refused the pull as an unknown host. A redirection (`2>&1`, `> out.txt`, `2>/dev/null`, `&> log`) and its target are now removed before the command is split, but only outside quotes, at the start of a word and with a plain target. Anything else stays, so a remote that git cannot resolve is still refused.
