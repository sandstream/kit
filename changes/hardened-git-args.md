### Added

- **Shared hardened git argument helper (`safeGitArgs` / `safeGitRefArgs`).** Centralize `core.fsmonitor=false`, `core.quotepath=off`, `log.showSignature=false`, `gpg.program=false`, `protocol.ext.allow=never`, `protocol.fd.allow=never`, and `--end-of-options` in `src/utils/git-args.ts` and adopt it in `post-pull-audit.ts`, `triage-clone-history.ts`, and `check-unpublished-commits.ts`.
