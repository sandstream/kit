# CI & git-host enforcement

kit's gates live at four layers. **Layers 1–3 are client-side and host-agnostic**
(a pre-commit hook or a Claude Code `PreToolUse` hook does not care whether the
remote is GitHub, GitLab, or Bitbucket). **Layer 4 is server-side and is where
true org-level enforcement lives — and it is host-specific.**

| Layer | What | Host-agnostic? | Enforces or advises? |
| --- | --- | :---: | --- |
| 1. Git hooks (pre-commit/pre-push) — `kit hooks` | ✅ identical everywhere | Blocks locally, but bypassable (`--no-verify`, not installed) |
| 2. Native agent hook (Claude Code `PreToolUse`, …) | ✅ (local) | Can truly block, where the agent supports it |
| 3. Rules file + allowlist (`CLAUDE.md`/`AGENTS.md`/…) | ✅ | **Advises** (the agent runs the gate) |
| 4. Server-side / CI (branch protection + pipeline + pre-receive) | ❌ host-specific | **True org-level enforce** |

> Local layers are advisory or bypassable. **Only layer 4 enforces at the org
> level**, and it differs per host. Do not present a local hook as
> org-enforcement.

## The CI job (layer 4) — `kit ci`

`kit ci` is host-agnostic: it runs the checks, exits non-zero on failure, and can
emit a host-native report (`--format github` annotations, `--format gitlab`
JUnit). Drop it into any runner. Generate a ready pipeline snippet with:

```bash
kit ci --init gitlab        # prints a .gitlab-ci.yml job to stdout
kit ci --init bitbucket     # prints a bitbucket-pipelines.yml step
kit ci --init gitlab --write # writes the file (only if absent — never clobbers)
```

### GitHub

kit ships its own SHA-pinned Actions; a hand-written unpinned workflow would
(correctly) be flagged by `kit gha-audit`, so `--init` does not generate one. Run
`kit ci` in a job and make it a **required status check** on the protected branch
(Settings → Branches → branch protection rule → *Require status checks to pass*).

### GitLab

`kit ci --init gitlab` emits a `kit-ci` job (`kit ci --format gitlab` → JUnit
artifact `kit-report.xml`). Enforce it:

- **Required pipeline:** Settings → Merge requests → *Pipelines must succeed*.
- **Protected branch:** Settings → Repository → Protected branches.
- **Self-managed server-side (true enforce):** a [push rule] or a server
  [pre-receive hook] rejects the push itself — not bypassable by `--no-verify`.
  kit does not install these (platform-admin territory); run `kit ci` from them.

### Bitbucket

`kit ci --init bitbucket` emits a `kit ci` step. Enforce it:

- **Merge checks:** Repository settings → Merge checks → *Minimum successful
  builds* (≥1) so the pipeline must pass before merge.
- **Branch permissions:** Repository settings → Branch restrictions.
- **Data Center server-side (true enforce):** a pre-receive hook rejects the
  push. Same division of labor: kit runs in it; admins install it.

## Cloud and container agent sessions

When running kit inside an ephemeral Linux container (for example a Claude Code cloud session):

1. **Install `mise` before `kit fix`** (as `root`, install into `/usr/local/bin/mise` so every subshell finds it):
   ```sh
   curl -fsSL https://mise.run -o /tmp/mise-install.sh
   MISE_INSTALL_PATH=/usr/local/bin/mise sh /tmp/mise-install.sh
   kit fix
   ```
2. **Allow scanner binary downloads when desired:** inside an agent session, kit skips downloading `bumblebee` by default (`KIT_ALLOW_DOWNLOAD` is off). Set `KIT_ALLOW_DOWNLOAD=1` in the container environment if you want `kit check` to download the pinned `bumblebee` binary automatically (or pre-install it and set `KIT_BUMBLEBEE_BIN`).
3. **Clean working tree:** `kit fix` writes local tool pins to `mise.local.toml` when no `mise.toml` or `.mise.toml` exists, and adds both `.kit-triage.jsonl` and `mise.local.toml` to `.gitignore` so cloud stop-hooks do not see untracked state files.

## What kit does and does not do

- **Does:** run as a host-agnostic gate (`kit ci`), generate GitLab/Bitbucket
  pipeline snippets, lint CI YAML for all three hosts (`kit gha-audit` covers
  GitHub Actions + `.gitlab-ci.yml` + `bitbucket-pipelines.yml`).
- **Does not:** install server-side/pre-receive hooks or branch-protection rules
  — those are platform-admin actions. kit documents the path; your admin wires
  the required check to the kit job.

[push rule]: https://docs.gitlab.com/ee/user/project/repository/push_rules.html
[pre-receive hook]: https://docs.gitlab.com/ee/administration/server_hooks.html

## Checks that never failed

`kit gha-audit --never-failed` lists the GitHub Actions checks on the newest pull request that failed in none of the last 100 failed workflow runs.
Such a check may guard something nobody has broken, or it may be unable to fail; a green tick looks the same for both.
It is a list to read, not a verdict, and it does not change the exit code. Exit 1 means GitHub could not be read.
It uses the same [GitHub access](./COMMANDS_SUPPLY_CHAIN.md#branch-protection-access-for-kit-gha-audit) as the rest of `kit gha-audit`. `--json` prints the names, the number of runs and their dates.
Not counted: a run that failed and then passed on a re-run, and checks from apps other than GitHub Actions.
