### Fixed

- **`gate-bash` stops fewer harmless commands.** One agent's commands of a month (27,616) were replayed
  through the gate; it refused 2,508, most of them for four reasons that are now read:
  - a path set once at the start of the command (`S=/tmp/x; cp a.txt $S/b.txt`) is read as that path,
    where this shell expands it (`src/install-gate-constants.ts`);
  - `npm ci` after a `cd` that does not lead the command is checked in every folder it can run in. A
    folder that does not exist yet is still refused, unless `git worktree add` makes it;
  - a search in file names, git output or `gh` output may name a token (`ls src | grep gh-token`). One
    fed by the environment, a script or a file with tokens is still refused;
  - `git -c core.hooksPath=/dev/null` is allowed for `clone`, `fetch`, `status` and other commands that
    no commit check hangs on. `commit`, `push` and a folder of hooks are still refused.
- **`KIT_ADVISORIES=0` may stand before one program that is not kit**, such as `node --test`, as
  `KIT_NON_INTERACTIVE=1` already may.
