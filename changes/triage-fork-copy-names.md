### Added

- **`kit triage repo` warns on a fork and names its parent; a copied name is a warning in repo and
  skill triage.** kit-research `trojanpony-fake-improved-skills-vs-kit` measured a fork named
  `ponytail-improved` at 100/100, the same as its upstream: kit fetched `fork` and `parent` and
  never read them. Repo triage now warns `fork of <parent>` (and the network `source` when it
  differs), with no extra request, and adds `fork worth a closer look` when the fork's name is the
  parent's plus `-improved`, `-enhanced`, `-fixed`, `-plus`, `-pro` or `-v2`, when another owner
  forked it less than 180 days ago, or when it has more stars than its parent. A repository or a
  skill whose name is an installed skill's name (Claude Code's and Codex's skill folders, project
  and user), its own frontmatter `name`, or a pack sibling's name plus one of those suffixes is a
  warning. Warnings only; deterministic, stdlib only.
