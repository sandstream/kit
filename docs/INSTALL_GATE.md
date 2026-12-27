# Install gate boundaries

The install gate inspects the pending command before supported agent tools execute it.
It does not prove that arbitrary shell code or installed dependencies are safe.

## Command wrappers

Kit reads wrapper options before the actual command. It consumes separate values, attached values, and short option groups.
It does not interpret the child's arguments as wrapper options.
For example, `env git show -Sneedle` remains a Git command.

Kit refuses `env -S`, `env --split-string`, and `flock -c` command strings.
It also refuses wrapper options whose argument boundaries it cannot determine.
These refusals apply before ecosystem detection, including commands that would otherwise pass through.
Use explicit command arguments without the unsupported option. For example, use `env npm install package` instead of an `env -S` string.

## Source configuration

Kit refuses uninspected source configuration for covered install and package runner commands:

- `pdm -c` or `pdm --config`.
- `uv --config-file` or `uvx --config-file`.
- `pipx --pip-args`.

This includes options before or after the subcommand, with separate or attached values.
Options after the runner's child command or `--` belong to the child.
Kit refuses source options when unknown flags leave that boundary uncertain.
For example, `uv run -- python app.py --config-file=settings.toml` does not select a package source through that option.

A previous package triage does not verify a source selected by an unread configuration file.
Remove the source configuration to use the default registry. Kit cannot verify installs with these options.

## Skills CLI

`npx skills add <source>` (and the same command through `npm exec`, a shell string or
another runner) triages the `skills` npm package and each repository source it names: a GitHub
source runs `kit triage repo`, a local path passes (a Windows drive path such as `C:\skills\pack` or
`C:/skills/pack`, or a UNC share, too), and any other source, or one the shell would
expand (`$`, `` ` ``, `{`, `*`, `?`), is refused. The values of the name options are not sources:
`--skill`/`-s`, `--agent`/`-a` and `--subagent` (inline as `--skill=*` or `-s*` too) and `--rename`
and `--metadata`, so `npx skills add owner/repo --skill '*'` triages `owner/repo`. skills 1.10 reads
every bare word after a list option as one more name; a later word that could be a path, a host or
a shell expansion is still read as a source, so a parser that takes only one value cannot slip a
source past the gate.

When the repository passes, kit reads the skills themselves before the command runs: it fetches the one
commit the command would install (`/tree/<ref>` in the URL is honoured) into a temporary folder, with
git hooks, symbolic links, submodules and password prompts off, runs `kit triage skill` on the skill
folders, and deletes the copy. Nothing from the repository is run. With `--skill <name>` only those
skills are read; a name that matches none makes it all of them. Refused: a skill that fails triage, a
repository that cannot be fetched within 45 seconds, one with no `SKILL.md` or more than 600, and a link
that leads out of the repository. Measured on 15 much-used skill repositories: 1 to 11 seconds each.

`skills update`, `skills upgrade` and a restore (`skills install` without a source,
`skills experimental_install`) fetch too, so they are gated the same way. The sources come from
`skills-lock.json` in the project and from the user's lock file (`-p` or `-g` picks one), at most 10
repositories. A skill from a website or another host, a lock entry whose two source fields disagree,
and a lock file that is missing or cannot be read are refused; name the skills to update to leave the
others out. `skills check` writes nothing and passes.

Not covered: the Skills CLI fetches again after the gate, so a push in between is not read, and a
version of the CLI that ignores a name installs more than kit read.

## Cloning or copying into a skills folder

An agent loads whatever sits in a skills folder at its next start, so `git clone <url> <dir>`,
`cp`, `mv` and `rsync` whose destination is in one are installs, the same as `npx skills add`.
Each needs a fresh `kit triage skill <source>` receipt (`.kit-triage.jsonl` in the gate's directory,
within the 7-day window every receipt reader uses), or the gate refuses it:

- the folders are the ones kit names elsewhere: `.claude/skills`, `.agents/skills`, `.codex/skills`
  (agent-sbom), `.cursor/skills`, `.opencode/skills`, `.gemini/skills`, `.github/skills` and
  `.grok/skills` (the skill posture), Windsurf's `.devin/skills` and `.windsurf/skills`, and Pi's
  `.pi/skills`, at any depth, so a project's own and the home directory's both count, plus
  `$CODEX_HOME/skills`, `~/.config/opencode/skills`, `~/.copilot/skills`,
  `~/.config/devin/skills` and `~/.pi/agent/skills`;
- the destination is resolved with `node:path` against the gate's directory and each `cd` (and
  `git -C`) in the command, with `~`, `$HOME` and set environment variables expanded, then compared
  by realpath and without case, so a symlink into a skills folder or `~/.Claude/Skills` counts;
- a GitHub source matches a receipt for `owner/repo` or its URL in any spelling; a local source must
  still hold the files that were triaged (the receipt's content digest), so an edit after the
  triage is refused;
- a destination or source that cannot be resolved (an unset variable, `$(…)`, a glob) is refused
  (fail-closed), and so is a relative destination after a `cd` that cannot be read;
- moving a skill that is already in a skills folder passes, as does `rsync` to another machine
  (`host:path`) and any destination outside the folders.

The same reading applies through `sudo`, `env`, `sh -c` and `$(…)`. Not covered: other ways of
writing files there (`ln -s`, `tar -x -C`, `unzip -d`, `curl -o`, an editor's `Write` tool, PowerShell
`Copy-Item`, `robocopy`), and skills folders of harnesses kit does not name.

## Agent plugin marketplaces

Adding a plugin marketplace is the trust decision for every plugin installed from it, so the gate
triages the marketplace repository when it is added. It treats Claude Code and Codex alike:

- `claude plugin marketplace add <source>`, `claude plugin install <plugin> --marketplace <source>`
  and `codex plugin marketplace add <source>` (also after Codex's `--ref <ref>` and `--sparse <path>`)
  run `kit triage repo` on a GitHub source (`owner/repo`, an `https://github.com/…` or `git@github.com:…` URL);
- a local path is the user's own code and passes, including a Windows drive path (`C:\x`, `C:/x`) or UNC share (`\\server\share`);
- any other source (another host, a URL to a `marketplace.json`) or no source is refused.

The same reading applies when the agent CLI is run through its npm package
(`npx @anthropic-ai/claude-code plugin …`, `npx @openai/codex plugin …`), a shell string, `env`,
`cd … &&` or an absolute path. `claude plugin install <plugin>@<marketplace>`, `claude plugin update`
and `codex plugin marketplace upgrade` fetch from a marketplace that was triaged when it was added
and pass.

Gemini CLI and Antigravity have shell installers too, and kit wires its gate into both agents, so
they get the same reading:

- `gemini extensions install <source>` (after `--ref <ref>`; also through `npx @google/gemini-cli`),
  `gemini skills install <source>` (after `--path <dir>` and `--scope <scope>`) and
  `agy plugin install <source>` run `kit triage repo` on a GitHub source;
- a local path passes, and so does an Antigravity store name (`firebase`,
  `firebase@antigravity-plugins-official`), which Antigravity fetches from its own store;
- any other source (another git host, `git@host:repo`, a `file://` URL) or no source is refused.

`gemini extensions update`, `gemini extensions link <path>` and `agy plugin list`/`enable`/`uninstall`
add no new source and pass. Not covered: a plugin or extension installed from an agent's own UI or
slash command (`/plugin install`, `/extensions install`, `/skills link`), which never reaches a Bash
hook, the installers of harnesses whose hook kit does not wire, and Antigravity's store contents,
which kit does not triage.

## Adding an MCP server from the shell

`claude mcp add <name> -- <command…>`, `codex mcp add <name> -- <command…>` and `gemini mcp add
<name> <command> [args…]` store a launch command that the agent runs at every start, outside every
hook. `claude mcp add x -- npx -y <pkg>` therefore runs `<pkg>` as surely as `npx -y <pkg>` does, so
the gate reads the stored command as if it ran now:

- everything after the first `--` is the command (Claude Code's `-e`/`--env` takes several values, so
  the options before it never move it); without `--`, the command starts at the second operand, after
  each CLI's value options (`--scope`, `--transport`, `--env`, `--header`, Codex's `--url` and OAuth
  options, Gemini's `--timeout`, `--description` and tool filters);
- `claude mcp add-json <name> '<json>'` is read the same way, from the JSON's `command` and `args`;
- the command goes through the same runner triage as a typed one: `npx`, `bunx`, `pnpm dlx`, `uvx`,
  `uv tool run`, `pipx run`, also inside `cmd /c` or `sh -c`, with the same refusals (an alternate
  registry, an unreadable target);
- a launch the gate does not triage passes, as it does when typed (`node ./server.js`, a local binary);
- a remote server (`--transport http|sse`, Codex's `--url`, a URL operand, JSON with only a `url`) is
  refused (`REMOTE MCP SERVER`, fail-closed). It fetches no package, so there is nothing to triage, but
  it adds tools and egress that no hook sees; a person adds it;
- an add with no command (`claude mcp add x --`, `codex mcp add x`) or with JSON that does not parse to
  a string `command` and string `args` is refused (`UNVERIFIED MCP SERVER`, fail-closed).

The same reading applies through the agent's npm package (`npx @openai/codex mcp add …`), a shell
string, `cd … &&` or an absolute path. Not covered: a server added by editing `.mcp.json`,
`~/.claude.json`, `~/.codex/config.toml` or another harness's MCP file directly, `claude mcp
add-from-claude-desktop` (it imports servers from Claude Desktop's file), Amazon Q's `q mcp add --command`,
and harnesses that add servers only from their UI (Cursor, OpenCode, Cline, Windsurf).

## Script files a command runs

`gate-bash` reads the script a command hands to a shell: `bash x.sh`, `source x.sh`, `. x.sh`, `./x.sh` with a shell
`#!` line or none, `bash < x.sh`, `cat x.sh | bash`, and the scripts those run, to four levels. Two rules differ on
purpose (the owner's decision, 2026-12-22):

| | A dangerous action kit can name | What kit cannot read or resolve |
|---|---|---|
| typed command | refused | refused |
| script file | refused, with the script and the line | runs, with one notice |

- **Named actions** are force pushes and pushes to the default branch, publishes, deploys, store
  submissions, merges, approvals of pull requests, reads of tokens, wallet keys and credential stores, moves of
  value, secrets and access changes, uploads of env files or credentials, `.env` files written through the
  shell, destructive removals, disk overwrites, cloud and data deletion, agents started with approvals off, changes to kit's trail or
  wiring, to git hooks or to the CA store, and a package that triage does not pass. `src/install-gate-script-rule.ts`
  holds the choice for every kind of refusal.
- **What kit cannot read** is, for example, a copy to `"$2"` that may be a skills folder, a download from a URL in a
  variable, a script past 64 KiB (its first 64 KiB are read), a script that does not exist yet, or a path in a variable.
- **No notice** is given where kit knows the answer without reading: a file renamed beside itself (`mv "$f.new" "$f"`),
  a target whose variables have only known values, and `source` of a file outside the project that does not exist, when
  nothing before it in the script can have made it. A program from the environment (`"$TOOL" build`) always gets one.
- **A `.env` in the script's own temporary directory** (`d=$(mktemp -d); echo K=v > "$d/.env"`) is a notice, because
  tests make fixtures that way. kit must be sure of the directory: the variable is set only from `mktemp -d`, that
  assignment has run before the write, the directory is a system temporary directory, and the script makes no link, sets no `PATH`, and copies or moves nothing that may be the file out of the directory. A
  `cd` into it counts only when a failure stops the script (`set -e` at the top, `|| exit`, `&&`). A `source` or `eval`
  that kit cannot read, and any other doubt, leaves the refusal. Every other rule is the same there: a push from such a
  directory is refused.
- **A package install** in a script is triaged as if typed. A package triage does not pass is refused. One kit cannot
  name, or a download with no triage receipt, gets the notice.
- **A script the command writes first** (`sed -i … x.sh; bash x.sh`) is refused: kit would read the old text. Text that
  is in the command, from a here-document, `echo` or `printf`, is read instead. Inside a script file it is a notice.
- **An action in a function that nothing calls** is a notice, not a refusal: many scripts source one library. A call
  through a name built from a variable is not seen.

The notice always goes to stderr. It reaches the agent in Claude Code and Codex (`additionalContext`) and in Antigravity
(`reason`). In Gemini CLI only the person sees it. Cursor's documentation does not say that it shows a message for an
allowed command. Copilot CLI, Cline and the OpenCode plugin do not show it.

Not covered: a script another program writes or changes while the command runs, a `mktemp` that another
file on PATH replaces, a script found through PATH by a bare
name, scripts in other languages, `make` and `npm run`, `.ps1`, `.bat` and `.cmd` files, and the other gates
(`gate-egress` does not read script files).

## Commands in variables

`gate-bash` writes the values a command sets itself into the command before it reads it: `X="git push --force"; $X`,
`F=--force; git push $F`, arrays, `for c in …`, `$(which git)`, and the arguments of a function or a `-c` program that
runs `"$@"`. A variable with several values is read with each of them.

What is left comes from elsewhere, and a typed command kit cannot read is refused (the owner's decision, 2026-12-21):
`eval "$X"`, `bash -c "$X"`, `eval "$(cat x)"`, `bash <<< "$X"`, `echo "$X" | sh`, `$CMD a`. To go on, type the
command itself or set the variable in the same command.

Allowed: a path that names its program (`"$HOME/bin/x"`), the conventional names `$SHELL`, `$PYTHON`, `$PYTHON3`,
`$NODE`, `$MAKE`, `$CC`, `$CXX`, `$EDITOR` and `$PAGER`, which are read as that tool, `eval "$(…)"` around a tool that
prints shell settings (`ssh-agent -s`, `brew shellenv`, `mise activate`), and `sh "$F"`.

Not covered: an unknown value inside a known command (`bash -c "cd $D && ls"`, `ssh host "$X"`), text another program
writes to a shell (`cat x | sh`), and variables set by a file the command sources.

## Removing a worktree

`gate-bash` refuses `git worktree remove --force` (also `-f`, `-f -f` and any prefix of `--force`) as a
command that cannot be undone, in the same class as `git clean -f` and `git reset --hard`: it deletes a
worktree that still holds uncommitted changes or untracked files. The refusal asks the person to run it.

Plain `git worktree remove <path>` stays allowed, because git itself refuses a worktree with uncommitted
or untracked work. `git worktree prune` stays allowed too: it only drops git's records of worktrees whose
directories are already gone. A plain `rm -rf <worktree>` of a sibling directory is not covered.

## Overwriting a disk

`gate-bash` refuses commands that write a whole disk or partition, and asks the person to run them
(`src/install-gate-disk.ts`): `dd of=`, `cp`, `tee`, `shred` and `>` onto a device such as `/dev/sdb`,
`mkfs*`, `wipefs` and `blkdiscard` on a device or a variable, `diskutil erase…`, `Clear-Disk`,
`Format-Volume` and `format D:`. Image files, loop devices, `/dev/null` and reading a disk pass.

## Cloud deletions and skipped infrastructure approval

`gate-bash` refuses these as commands that cannot be undone, like `git push --force`: the refusal names
the command and asks the person to run it themselves (`src/install-gate-cloud.ts`).

- **Cloud keys and administrator rights**: `aws iam create-access-key` and `create-user`,
  `gcloud iam service-accounts keys create`, `az ad sp create-for-rbac`, and a grant of an owner or
  administrator role (`AdministratorAccess`, `roles/owner`, `Owner`), also when the role is in a variable.
  A key can be deleted again, so the refusal says that it leaves the machine, not that it cannot be undone
  (`src/install-gate-cloud-access.ts`).
- **Cloud resource deletion**: `aws s3 rb`, `aws s3 rm --recursive`, `aws ec2 terminate-instances`,
  `aws iam delete-user`, `aws cloudtrail stop-logging`, `aws kms schedule-key-deletion`,
  `aws cloudformation delete-stack` and `sam delete`. These are the shapes of Elastic's *Destructive AWS
  CLI* rule, each measured at exit 0 before. AWS global options before the service (`--profile`,
  `--region`, …) are skipped.
- **A whole project or resource group**: `gcloud projects delete` and `az group delete`, which take
  everything in them along.
- **Infrastructure change with approval skipped**: `terraform apply` and `terraform destroy` with
  `-auto-approve` (also `--auto-approve` and `-auto-approve=true`), after `-chdir=…` too.

They are read through the same carriers as the rest of the class (`sudo`, `env`, `sh -c`, `$(…)`, …).
Allowed: reads (`aws s3 ls`, `terraform plan`), a single-object `aws s3 rm`, dry runs (`--dryrun`,
`--dry-run`), and `terraform apply` or `destroy` without `-auto-approve`, which stops at terraform's own
"Enter a value: yes" question after the harness has asked about the command. Not covered: other `gcloud` and
`az` deletions, such as one virtual machine, OpenTofu (`tofu`), and approval skipped another way
(`TF_CLI_ARGS`, `yes | terraform apply`, or applying a saved plan file, which terraform does not ask
about).

## Containers with full access to the machine

`gate-bash` refuses `docker`, `podman` and `nerdctl` `run`, `create` and `exec` that give the container
the machine it runs on (`src/install-gate-containers.ts`): `--privileged`, `--cap-add ALL` or
`SYS_ADMIN`, the whole disk (`-v /:/host`), and the engine's own socket (`docker.sock`). A project folder
as a volume passes, and so does the same word as an argument to the program inside. Not covered: Compose,
devcontainer and pod files, `--pid=host`, `--device`, an option in a variable, and an engine on another
machine.

## Preview deploys ask

A preview deploy (`vercel`, `netlify deploy`, …) puts code on a public address but not in production. In
Claude Code on the person's own machine `gate-bash` asks (ADR-0010). Everywhere else it refuses as before:
a cloud session, CI, `kit` run by Codex (which runs a command its hook asks about) and any harness whose
call kit does not recognise. A production deploy is always refused.

## Stashing in a repository with more than one worktree

`refs/stash` lives in the repository's common directory, so every worktree of a repository shares one
stash stack. With several agents in several worktrees, one agent's `git stash pop` can apply the entry
another agent pushed; that once swapped changes between two sessions.

So where the repository has more than one worktree, `gate-bash` refuses the `git stash` forms that write
the stack (`git stash`, `git stash -m …`, `push`, `save`, `store`) or apply an entry from it (`pop`,
`apply`, `branch`). The refusal names the number of worktrees and the alternatives: commit to a WIP
branch, use a separate worktree, or restore a file with `git show origin/main:<path> > <path>`.
`git stash list`, `git stash show` and `git stash create` stay allowed. `git stash drop` and
`git stash clear` are refused in every repository, as commands that cannot be undone. In a repository
with exactly one worktree every other form stays allowed.

- The worktrees are counted with `git worktree list --porcelain`, run in each directory the command may
  run git in: the gate's directory, each `cd`, and `git -C <dir>`. A worktree git marks `prunable` (its
  directory is gone) and a bare repository's own entry are not counted.
- The command is read like the rest of the gate: `git -c k=v stash`, quoted words, chains, `sh -c '…'`
  and `$(…)`.
- Fail-closed: when the count cannot be read (git does not run, the directory is not a repository, or
  `--git-dir`/`--work-tree` points elsewhere) the writing forms are refused.
- Not covered: `GIT_DIR=… git stash` (an environment assignment is not read), and `--autostash` on
  `git rebase`, `git merge` and `git pull`, which writes the stash only when re-applying the
  changes conflicts.

## Bare installs

A bare `npm install`, `npm ci`, `npm update`, `pnpm install`, `yarn` or `bun install` names no package.
It fetches every dependency that `package.json` declares.

- When git tracks `package.json`, `kit triage check-deps` gates a new dependency at commit. The gate allows the install.
- When git does not track it (a Claude Code skill, an unpacked download, a scratch folder), no commit gates it.
  The gate blocks the install until every direct dependency (`dependencies`, `devDependencies`, `optionalDependencies`)
  has a triage receipt in `.kit-triage.jsonl` from the last 7 days. The message names the missing ones and the command to run,
  for example `cd <dir> && kit triage npm axe-core playwright`.
- A git, URL or GitHub-shorthand dependency has no registry triage and blocks the install. A `file:`, `link:` or `workspace:` dependency is skipped.
  An `npm:` alias is triaged under the real package name.
- The gate follows leading `cd <path> &&` steps and `--prefix <dir>` or `-C <dir>`. A `cd` it cannot resolve statically
  (`$VAR`, `$(...)`, a `cd` that does not lead the command) blocks the install. On Windows write the path with forward slashes: the command tokenizer reads a backslash as an escape, so a backslash path is refused as unverifiable (still blocked, never allowed).

- The gate refuses the install when the folder has its own `.npmrc` (it can name another registry) or when the lockfile
  (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`) resolves a package from outside the default
  registry. A folder that holds `.yarnrc`, `.yarnrc.yml`, `bunfig.toml`, `.pnpmfile.cjs`, `bun.lock` or `bun.lockb` is
  refused too: those steer the install or are not parsed here.
- It follows one directory flag: `--prefix` and `-C` for npm, `--prefix`, `-C` and `--dir` for pnpm, `--cwd` for yarn and bun.
  More than one, an `NPM_CONFIG_*` assignment or `env -C` blocks the install, because npm and this gate could pick different folders.
  A flag of another program, such as `git -C`, is not read as npm's.

A tracked `package.json` stays allowed. That relies on `kit triage check-deps` running at commit, which holds only where kit's hooks are
installed. A freshly cloned repository whose hooks are not installed is therefore not covered. Closing that would block `npm ci` in every
checkout, so it is left as a policy decision for the maintainer.

`pip install -r <file>` (also `pip3`, `python -m pip`, `uv pip install`, and the `--requirement` spellings) is held to the same rule.
A requirements file that git does not track needs a `kit triage pip` receipt from the last 7 days for every requirement it names,
matched by normalised PyPI name (`Example_Pkg` and `example-pkg` are one name). A nested `-r`, an index or find-links option,
an editable, a URL or a `name @ url` reference blocks the install; a local path is skipped. A tracked file, or one that does not
exist, stays allowed. A receipt whose timestamp is missing or does not parse is not fresh.

`pip-sync <file>...`, `python -m piptools sync` and `uv pip sync <file>...` install the files they name the same way and
are held to the same rule, with the same message. `pip-sync` with no file reads `requirements.txt`. An index option,
`--find-links`, `--pip-args`, `--config`, `--config-file`, uv's `--directory` or `-` (stdin) blocks the sync.

The gate does not triage transitive dependencies, and a receipt matches a package by name, not by version.
Receipts are per directory, so triage from the directory you install in.

## Refusing what the gate only names: `[policy].untriaged_scripts`

The gate names, on stderr, what an allowed command runs without triage: a bare install that runs lifecycle scripts
(the project's own `preinstall`, `install`, `postinstall` or `prepare`, and the install scripts of locked packages),
and a remote script from a host it does not triage. A non-GitHub download piped to a shell is already refused.
Naming is the default. To refuse instead, opt in in `.kit.toml`:

```toml
[policy]
untriaged_scripts = "deny"   # default "notice"
```

With `"deny"`, `gate-bash` refuses each command it would have named, and says what it runs and the safe
alternative: triage first (`kit triage npm <name>` for each package it names; download a remote script, read it, then
run the file), or run the install with `--ignore-scripts`, which the gate allows. It also refuses, fail-closed, a
command of that class it cannot read: a download piped into a command named by a variable or a substitution
(`curl … | $SHELL`), and a command over 100,000 characters that mentions a download or an install. A value other than
`"notice"` or `"deny"` fails to load; while the key is set in a `.kit.toml` that does not load, the gate treats it
as `"deny"`.

The key is unsigned config, like the rest of `[policy]`: an agent that can edit `.kit.toml` can set it back to
`"notice"`. It narrows what the gate allows and never grants anything. It applies to every harness that routes its
shell tool through `gate-bash`.

## Prebuilt binaries and release archives

A download alone is allowed. A download that the same command then extracts and runs, makes executable, builds or puts on PATH
is an install, and the gate blocks it (exit 2) until `kit triage release <url>` has recorded a receipt for that exact URL in
`.kit-triage.jsonl` in the directory the command runs in, within the last 7 days. The message names the URL and the command, for example
`kit triage release https://h.example/releases/v1.2.3/tool-linux-amd64.tar.gz`.

- **Fetches:** `curl -o`/`-O` (also `-J`, `--remote-name`, `--url`), `wget` (with or without `-O`), `gh release download -R <o/r> <tag> -p <asset>`,
  PowerShell `Invoke-WebRequest`/`iwr`/`Invoke-RestMethod`/`curl`/`wget` with `-OutFile`, and `Start-BitsTransfer`. A fetch to stdout piped
  into `tar x`, `gunzip` or similar counts as fetched and extracted.
- **Extractions:** `tar`/`bsdtar` with `x`, `unzip`, `7z x`, `gunzip`/`xz -d`/`bunzip2`/`unzstd`, and `Expand-Archive`. Extraction alone
  is allowed, except into an install location (`-C /usr/local`, `/opt`, any `bin` directory, `~/.local`, `C:\Program Files`, `$env:ProgramFiles`).
- **Steps that make it an install:** `chmod` with an execute bit or `Unblock-File` on a fetched or extracted file; running it (`./tool`,
  `sh x.sh`, `python x.py`, `Start-Process`, `& .\x.exe`, `msiexec /i`). msiexec's switches are read in any order and with `/` or `-`
  (`/qn /i f`, `/package f`, `/fa f`, `/p f`, `/x f`), and an interpreter or `msiexec` launched through `Start-Process` (`-FilePath`,
  `-ArgumentList` as one string or an array) or cmd's `start [/wait] msiexec /i f` is read the same way. `msiexec /x {product-code}` and
  `Start-Process notepad` name no fetched file and stay allowed. Then: `mv`, `cp`, `ln`, `rsync`, `Move-Item` or `Copy-Item` onto PATH
  (`/usr/local/bin` and other `bin` directories, `~`, `$HOME`, `/home/*`, `/Users/*`, `$env:LOCALAPPDATA`, `%LOCALAPPDATA%`, `C:\Program Files`);
  and `install` anywhere, since it sets the mode. A rename (`mv a.tgz b.tgz`) keeps the file's origin.
- **Source tarballs count.** `./configure`, `make` and `cmake` run build files that came in the download. A build after `cd` into the extracted
  tree, or with `make -C <dir>`, is treated as running the fetched code. A build in your own tree after extracting a dataset next to it is not,
  and neither is `python train.py`: a bare script name only counts once the command has `cd`'d into the extracted tree.
- **Fail-closed:** a chain whose URL or file name the shell expands (`curl -o x $URL`), `gh release download` with a glob or without `-R` and a
  tag, `curl -K`, `wget -i`, or a move to a destination the shell expands is refused as unverifiable. With no directory to read receipts from,
  the chain is refused.
- **Not chains:** `chmod +x ./scripts/build.sh` with no download in the command, `git clone`, and a download whose file is only read
  (`jq . a.json`).

The receipt binds the URL; the digest of the file `kit triage release` checked is recorded beside it, but the gate cannot see the bytes a later
download receives. A download in one tool call and its execution in a later one are separate commands, so the gate does not chain them.
A `releases/latest/download` URL never passes triage: triage the tag's URL. The same reading applies when the command arrives through
the `PowerShell` tool name; in Claude Code the `gate-bash` hook is registered for the `Bash` and `PowerShell` tools. Tested on Linux; the
PowerShell and Windows-path cases are tests that also run on the Windows CI shards. The macOS job (`.github/workflows/macos.yml`) does not run these tests, so macOS is unverified.

## A bin named after another package

A plain `npx <name>` (also `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`) with no local install fetches the
unscoped npm name `<name>`. When `<name>` is a bin of a scoped package, that is usually a different package.
`@metaharness/redblue` ships a bin `redblue`, and `npx redblue` without it installed runs an unrelated 2017 package.

- `kit triage npm <pkg>` asks the registry about every bin of `<pkg>` whose name is not `<pkg>` itself.
  It reports `other` (another package owns the name, with its version, maintainers and creation date) or
  `unclaimed` (the name is free, so anyone can register it) as a warning. A bin named after the package itself is `same`.
- Both findings are written to `.kit-triage.jsonl` as `npm-bin` records, whatever the verdict. They are not pass receipts.
- The gate refuses the runner when a record names `<name>`, and says which scoped package to install or to run with `npx -p @scope/pkg <name>`.
- A local `node_modules/.bin/<name>` still allows it, as before, unless the command may change directory first.
  A `kit triage npm <name>` PASS newer than the record also allows it: that is how you say you mean the unscoped package.
- Without a record the gate triages `<name>` as before. It cannot know a README meant another package until that package has been triaged in this directory.

## Linux host tampering

`gate-bash` refuses the Linux twins of the Windows and macOS security-control rows, with the same
reply: it names the command and asks the person to run it themselves. A honeypot bot's post-login
playbook ran 18 command shapes through the gate and 16 passed (kit-research
`weak-password-honeypot-xorddos-vs-kit`). Refused now:

- **a system service stopped, disabled or masked**: `systemctl stop|disable|mask|kill <unit>` and
  `service <unit> stop`, for any unit. The bot stopped `aegis` and `YDService`, cloud agents whose
  names no list of security units would carry, so a list would fail open on the next vendor's
  agent. `systemctl --user` acts on the user's own session services and passes, as do `status`,
  `restart` and `list-units`;
- **the firewall turned off**: `ufw disable` (`systemctl stop firewalld` is a stopped service);
- **a file made immutable**: `chattr +i` (also `+ai`, `=i`, `-R`), anywhere, because it locks a
  later fix out; `chattr -i` passes;
- **a boot or schedule path written**: `/etc/cron*` (`/etc/crontab`, `/etc/cron.d`, `/etc/cron.hourly`,
  …), `/etc/init.d`, `/etc/rc*.d`, `/etc/rc.local` and `/etc/systemd/system`, by a redirect (`>`,
  `>>`), `tee`, `sed -i`, or as the destination of `cp`, `mv`, `install`, `ln` or `rsync`;
- **a system binary replaced**: any `mv` operand, or the destination of `cp`, `install`, `ln`,
  `rsync`, `tee` or a redirect, under `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`. `/usr/local/bin`
  is where a user installs their own tools, and passes.

Paths are read as POSIX paths, normalised (`/etc/../etc/crontab`), and resolved against a literal
`cd /dir` earlier in the command; a relative path with no such `cd` is not read. A scratch copy
(`/tmp/s/etc/crontab`, `/tmp/s/bin/wget`) is not the host's and passes. The gate reads through
`sudo` and the other wrappers, `sh -c` and `$(…)`, and text that only mentions a command (`git
commit -m`, `grep`, `echo`) passes.

Of the 16 measured shapes, 9 are refused. These pass, with the reason: a scratch copy run from a
scratch directory or from `/dev/shm` (tmpfs is ordinary scratch space), `sed -i` on a scratch
crontab, renaming binaries in a scratch `bin`, writing a scratch `init.d` script, and `shutdown -h
now`, which stops the machine but weakens no control. Not refused, because the note did not
measure them: `iptables -F`/`nft flush ruleset`, a user crontab (`crontab <file>`), `systemctl
--user` units and `~/.config/systemd/user`.

## A push to the default branch

`gate-bash` refuses `git push origin main` and `git push origin HEAD:main` as commands that cannot be undone.
A push that names no branch is read against the repository the gate runs in:

- `git push`, `git push origin` and `git push origin HEAD` (or `@`) update the current branch, read from `.git/HEAD`
  without running git. A worktree's `.git` file is followed to its gitdir, and a subdirectory to the repository above it.
  On `main` or `master` the push is refused the same way. On a feature branch it is allowed.
- `push.default=upstream` (or `tracking`) pushes to `branch.<name>.merge`, so a feature branch that tracks `main` is refused.
  `push.default=matching`, or a `remote.<name>.push` refspec with `*`, can update every branch and is refused.
  `push.default=nothing` and a detached `HEAD` update no branch. The repository config and the global one
  (`GIT_CONFIG_GLOBAL`, else `$XDG_CONFIG_HOME/git/config` and `~/.gitconfig`) are read; the system config and `include` are not.
- A `cd <dir>` in the command and `git -C <dir>` are followed. Every directory the command may push from is checked.
- **Fail-closed:** a repository whose `HEAD` cannot be read, a `cd` the gate cannot resolve (`$DIR`, `cd -`), `--git-dir`,
  `--work-tree` or `-c push.*`/`remote.*`/`branch.*` refuses a push that names no branch. Outside any repository the
  push is allowed, because git itself refuses it. `git push --tags` pushes no branch and stays allowed.

The directory is the one the gate process runs in. `GIT_DIR` set in the command is not read.

## Upgrading kit itself

`kit upgrade --self` triages kit's own npm package before it installs it, with the same cooling period as any other package: a version younger than 14 days is refused. The update notice names only a version that has passed that period.

A person who publishes kit can skip the wait for a release they signed. List the fingerprint of your release-signing key in `~/.kit/defaults.toml`:

```toml
[self_upgrade]
trusted_tag_signers = ["F6BBD5CDAFA615C51F43D73206EA76F88AC0482A"]
```

When triage refuses the newest version, `kit upgrade --self` then checks two things before it waives the cooling period for that one version:

1. The tag `v<version>` in github.com/sandstream/kit has a good signature from a listed key. kit checks it with your own gpg (`git verify-tag`), and the tag's `package.json` must name `sandstream-kit` at that version.
2. The npm package has SLSA provenance that names that repository, `.github/workflows/publish.yml` and that exact tag, for the exact tarball npm serves. `npm audit signatures` checks the Sigstore signature of that provenance. This needs npm 11 or later.

If both hold, triage runs again on that exact version with only the cooling check turned off, and kit installs that version. Everything else in triage still applies. Without a listed key, nothing changes. Source: `src/self-upgrade-release.ts`.

## Warnings on an install that passes

A triage that passes can still warn: a release inside the cooling period, a single maintainer, a
very new package, an `npx` bin name nobody has registered. The gate prints each on its own
`warning: <package>: <text>` line and allows the call. Two kinds rarely change what a person does,
no declared licence and no recent release, so the gate prints them last as one
`note: <kind>: <packages>` line per kind. A warning about another bin of a package that `npx` or
`npm exec` runs is left out: the command picks the bin. `KIT_GATE_VERBOSE=1` prints every folded
warning in full. A very new package is not folded: it is a sign of a lookalike name.

## Limits

This command inspection does not replace dependency checks after a Git update.
Local code, implicit project configuration, lockfile contents, and arbitrary shell programs need separate checks.
An allowed command means that this gate found no blocking condition within its inspected scope.
