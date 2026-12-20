### Security

- **`gate-bash` refuses `rm -r` over tracked files with uncommitted changes.** `rm -rf src` passed with exit 0 even when `src` held modified or staged tracked files. For a recursive `rm`, each named path is now checked with `git status --porcelain` (no shell, bounded timeout) and the command is refused as "discards uncommitted work", naming up to five files and suggesting a commit or `git diff > work.patch`. Clean paths, untracked-only paths and paths outside a repository still pass (`src/install-gate-rm-dirty.ts`).
