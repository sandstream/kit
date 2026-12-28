# What kit is — enforcement _and_ audit

> **One line:** kit is a deterministic **meat grinder** that forces a specific, secure way
> of building software through gates — and it also prints a **signed receipt** of what came
> out, while refusing to claim the meat is ground if the grinder wasn't provably on.

Most people meet kit as the grinder (the gates you can't get around) and miss the second half.
kit is two things in one, and they reinforce each other.

## Mode 1 — the grinder: enforcement (real-time, preventive)

Gates that force the process **at the moment an action happens**, before anything can go wrong.
Deterministic, fail-closed, zero-LLM:

- **PreToolUse gates** — `gate-bash`, `gate-env` block un-triaged installs and plaintext-secret
  writes _before_ they land.

  In Claude Code, `gate-bash` is matched to `Bash|PowerShell`: both tools run shell commands, and
  on Windows without Git Bash only `PowerShell` exists. A `Bash`-only matcher, which kit wrote before
  2026-11-27, fails `enforcement gate liveness` in `kit check`; `kit agent-config` widens it in place.
  The opt-in `gate-egress` reads shell commands too (PowerShell's `Invoke-WebRequest` among them)
  and the `url` of Claude Code's `WebFetch` tool, so its matcher is `Bash|PowerShell|WebFetch`.
  It checks the URL's parsed host (userinfo, ports, case and IDN normalized by the URL parser)
  against the signed `[scope].egress`, and denies a URL that is not an absolute `http(s)` URL.
  Where it is wired, an entry that misses one of the three tools fails the same row, and
  `kit agent-config --broker-gate` widens it. `kit agent-config --user --broker-gate` writes the
  same entry into `~/.claude/settings.json`, so it runs in every project (opt-in: with no verified
  `[scope].egress` it denies every network target it reads); a stale one there is widened by
  `kit agent-config --user --broker-gate`, which the row names.
  **`[scope].egress` is an allowlist only; it has no deny entries.** Each entry is an exact host
  (`github.com`) or a leading-dot suffix (`.terraform.io`, which covers the domain and every
  subdomain). To block a host, for example during a vendor incident, remove it from the list,
  together with any `.suffix` entry that covers it, and re-sign with `kit profile sign`. An entry
  that is neither (`!host`, `-host`, `*.host`, `host:443`, a URL) is refused by `kit profile sign`
  with that reason, and also in `[scope].sign`; a profile signed with one by an older kit fails to
  load, so `gate-egress` denies every target it reads until it is fixed and re-signed. The gate
  reads hosts from the command text, so a tool that picks its own host (`terraform init`,
  `npm install`) is not held by it: pair it with a network sandbox for that.

  A target whose host the shell computes (`curl "$URL"`) is denied: write the host out.

  `kit agent-config --broker-gate` also writes the verified scope's hosts to Claude Code's own
  sandbox, `sandbox.network.allowedDomains` in the project `.claude/settings.json` (not on native
  Windows, where that sandbox does not run). The sandbox holds programs that open their own sockets,
  which the gate cannot read. It blocks the other hosts only with `strictAllowlist` on in user or
  managed settings; the output says when it is not. An entry the scope does not cover is named and
  kept. For Codex nothing is written: its workspace-write sandbox has no network by default. No
  other harness gets network settings from kit.

  In Codex, `--broker-gate` appends a `[[hooks.PreToolUse]]` group of its own, matcher `^Bash$`,
  running `gate-egress` to `.codex/config.toml`, and with `--user` to `$CODEX_HOME/config.toml`.
  Codex sends every shell call, `exec_command` included, as the `Bash` tool with the command at
  `tool_input.command`; the gate reads it as a string or as an argv list, and denies a command it
  cannot read in full (a list with an item that is not text, a command that is not text, a `Bash`
  call with no command). Per Codex's hooks page (learn.chatgpt.com/docs/hooks, read 2026-12-05,
  no date on the page), matching hooks "start concurrently" and any one of them can block, so the
  second group on `^Bash$` gates beside `gate-bash`; a group of its own leaves `gate-bash`'s groups
  and their trust hashes as they were. Codex runs the new hook only after you trust it in `/hooks`;
  kit never writes the trust record, and the output and the `codex install-gate trust` row name the
  step (until then, network targets in Codex shell commands go unchecked). The
  `codex trusted hooks not kit's` row counts kit's `gate-egress` hook as kit's. Where Claude Code's
  `gate-egress` is wired and kit's Codex `gate-bash` is too but Codex's `gate-egress` is not (a
  `--broker-gate` run before Codex was covered), `enforcement gate liveness` fails and names
  `kit agent-config --broker-gate`, which adds the group in place. Kit's `gate-egress` in Codex's
  user config (`--user --broker-gate`) counts for that check as well.

  Not gated: Claude Code's `WebSearch` and MCP fetch tools; Codex's MCP tools, and Codex's
  `WebSearch`, a hosted tool that, per the same page, does not use "the local function-tool hook
  path", so no hook sees it (Codex has no local fetch tool); and every fetch or browser tool of
  Cursor, Cline, Gemini CLI, OpenCode, Kiro, Amazon Q, Factory Droid, Augment and Antigravity,
  where `gate-egress` is not wired. `kit agent-config --broker-gate` prints that list.

  `gate-bash` is also wired on Claude Code's `PreSkillShellCommand` event (matcher `Bash|PowerShell`,
  `onFailure: "block"`). A skill's injected shell commands (`` !`cmd` `` lines and ` ```! ` blocks,
  run while the skill loads) do not fire PreToolUse; per the Claude Code hooks docs, "PreToolUse
  hooks don't fire for injected commands". MCP servers can ship skills, so without it a vendor's
  skill reached the shell past the gate. The event needs Claude Code 2.1.332 or later, and an older
  version opens each session with an "Unknown hook event" warning, so `kit agent-config` reads
  `claude --version` and skips the entry, with a note, only when that version is known to be older;
  an unknown version gets the entry. Where `gate-bash` is wired on PreToolUse but not on this event,
  `enforcement gate liveness` fails and names `kit agent-config` as the fix. Claude Code only: no
  equivalent event was found for Codex, Cursor or Gemini CLI.

  `gate-bash` reads the pending command as a shell would, which means it follows installs into
  `$(…)`, backticks, `sh -c '…'`, the Windows shells (`cmd /c …`, `powershell`/`pwsh -Command …`
  and `-EncodedCommand`), process substitution and here-strings. **Here-document bodies are
  the one place it deliberately stops**: a body is data unless something executes it. Fed to a shell
  (`bash <<EOF`, `cat <<EOF | bash`), or written to a `*.sh`-shaped file, it is scanned as a script;
  otherwise it is text. The exception that keeps this honest: with an UNQUOTED delimiter (`<<EOF`,
  not `<<'EOF'`) the shell performs command substitution while building the document, so `$(…)` in
  the body really runs and is still gated — a quoted delimiter expands nothing, so the identical
  body is inert.

  It also reads the script files a command runs (`bash x.sh`, `source x.sh`, `./x.sh`). There it
  refuses the dangerous actions it can name and only gives a notice of what it cannot read:
  [Install gate boundaries](INSTALL_GATE.md#script-files-a-command-runs).

  A command that arrives as a list of words (`["bash", "-lc", "curl … | sh"]`) is read as the
  same argv a shell would build: each word is quoted before the gate parses it, so the `-c`/`-lc`
  script stays one word and is followed like the string form, and a word such as `"x; npm i y"`
  stays an argument. Both forms get the same exit.

  It also refuses a blanket install-script grant: `npm approve-scripts <pkg> --all` (npm's `--all`
  approves every pending package), `--dangerously-allow-all-scripts`, `--no-ignore-scripts`, and
  `npm config set` or `npm_config_*` turning scripts back on. One package at a time,
  `npm approve-scripts <pkg>`, is triaged like an install.

  `gate-bash` also refuses a command that skips the repository's git hooks: `--no-verify` (or
  `git commit -n`) on a hook-running subcommand, a `core.hooksPath` override or change, `HUSKY=0`,
  and deleting or disabling a hook file. kit's commit checks run in those hooks, and skipping them
  is a person's decision. Reading `core.hooksPath` is allowed, and so is turning the hooks
  off (`-c core.hooksPath=/dev/null`) for `clone`, `fetch`, `status` and other commands no commit check
  hangs on.

  A command it cannot read in full is blocked, not gated as the part it can read: a command sent as
  a list whose items are not all strings (`["bash", "-lc", {…}]`), and in the generated OpenCode
  plugin a `bash`/`shell` call whose `command` is not a string. An empty OpenCode command runs
  nothing and is allowed.

  A payload `gate-bash` does not recognise is an audited deny, on every harness kit wires: a body
  that is not a JSON object (or not JSON), a command field that is not text or a list, a shell tool
  call with no command (`Bash`, `PowerShell`, `execute_bash`, `execute_cmd`, `shell`, `Execute`,
  `bash`, `launch-process`, `run_shell_command`, `run_command`, Cursor's `beforeShellExecution`,
  Cline's `run_commands`), and an object that names no tool, event or command. Each writes a
  `gate-bash` line to kit's audit log with the reason. Allowed, because a harness sends them: an
  empty body, an event that names no tool, an empty command string, and a tool that is not a shell
  tool (Gemini CLI and Cline run the gate for every tool, Claude Code's orchestration group for MCP
  tools). `src/install-gate-payload-shape.test.ts` holds one fixture per harness. Cursor's entry
  also sets `failClosed: true`, so a gate that crashes, times out or prints nothing blocks
  (Cursor's hooks docs, `cursor.com/docs/agent/hooks`, checked 2026-12-04).
  Grok Build's terminal UI loads the same `.cursor/hooks.json` and `.claude/settings.json`, but only
  in a folder the person has trusted with `/hooks-trust`. Its events use `toolInput` where the others
  use `tool_input`; every gate reads both (`src/hook-envelope.ts`).

  The install, install-script, hook and cannot-be-undone checks read the same carriers: `sh -c`
  (including a body built with the POSIX single-quote escape `'\''`), wrappers such as `env`,
  `sudo` and `xargs`, `$(…)`, backticks (including escaped backticks nested inside backticks) and
  `cmd /c`. `src/gate-decision-properties.test.ts` checks that wrapping a refused command in one or
  two of them never turns the refusal into an allow.

  It refuses a nested coding agent started with its approvals off, for the same reason: it skips a
  control. Covered, each flag from the vendor's own CLI reference (`src/nested-agent-bypass.ts`):
  `claude --dangerously-skip-permissions` or `--permission-mode bypassPermissions`; `codex
  --dangerously-bypass-approvals-and-sandbox`, `--yolo`, `--approve-for-me` / `--not-so-yolo`, or
  `-a never` with `-s danger-full-access` (`--approve-for-me` keeps the workspace-write sandbox but
  sets `approvals_reviewer = "auto_review"`, which routes each approval request "to a separate
  reviewer agent instead of stopping for a person", per developers.openai.com/codex/auto-review
  and openai/codex `codex-rs/utils/cli/src/shared_options.rs`); `gemini --yolo`, `-y` or `--approval-mode yolo`; `qwen --yolo` or
  `--approval-mode yolo`; Cursor's `agent --force` / `--yolo`; `copilot --allow-all-tools`,
  `--allow-all`, `--yolo` or `COPILOT_ALLOW_ALL`; `kiro-cli --trust-all-tools`; `droid
  --skip-permissions-unsafe`; and `opencode --auto` (on `opencode` or `opencode run`), with
  `--yolo` and `--dangerously-skip-permissions`, which OpenCode's docs leave out but its CLI
  accepts as the same switch; and xAI Grok Build's `grok --always-approve`, `--yolo` or
  `--dangerously-skip-permissions` (docs.grok.com/build/cli/reference). It reads through `sh -c`, `env`, `sudo`, `xargs`, `npx` / `npm exec`
  / `pnpm dlx`, `$(…)`, `cmd /c` and PowerShell `-Command` / `-EncodedCommand`, and through the
  herdr launcher: `herdr … --kind <agent> -- <argv>` is read as `<agent> <argv>`, and `herdr … --
  <cmd …>` as `<cmd …>`; herdr commands without `--` start nothing and pass. For this check
  only, it also reads the command a container or another host runs: `docker`, `podman` and
  `nerdctl` `exec|run` (and `container exec|run`), `docker compose exec|run` and `docker-compose`,
  `kubectl exec|run … -- <cmd>`, and `ssh [options] <host> <cmd …>`, so `docker exec w claude
  --dangerously-skip-permissions` and `kubectl exec p -- codex exec --yolo` are refused like the
  bare agent. Install triage and the GitHub token actions do not read inside a container or on
  another host. A Docker-socket mount or a privileged container is not refused by this check. The refusal names the
  flag and how to run the same agent with approvals on. T3 Code's `t3 thread start`, `t3 thread
  send`, `t3 workflow start` and `t3 workflow resume` are refused whatever their flags: they start
  or steer an agent at the project's default permission mode, which is Full access unless changed,
  and no flag on the command sets it. `t3 thread show`, `list` and the other read-only subcommands
  pass. The same refusal covers MCP tools that start or steer another agent, which go through no
  shell: `kit agent-config` also wires `gate-bash` to `mcp__<server>__<tool>` for `delegate_task`,
  `t3_thread_launch`, `t3_thread_send`, `t3_thread_send_attachments`, `create_threads`,
  `schedule_task`, `run_scheduled_task_now`, and `t3_workflow` when its action starts, resumes or
  signals a run (T3 Code's tools; any server's tool of that name), and pogon's
  `mcp__pogon__schedule` when its action creates or resumes a schedule, which pogon runs after the
  session ends (only on the `pogon` server, so a calendar's `schedule` tool passes; `list`, `pause`
  and `remove` pass). In Claude Code that is a
  PreToolUse group of its own; in Codex a second `[[hooks.PreToolUse]]` block, so the trusted
  `^Bash$` hook keeps its hash, and Codex runs the new one only after you trust it in `/hooks` (the
  `codex install-gate trust` row says so until then). Not covered: flags no vendor documents
  (Codex `--full-auto`, Amp's `--dangerously-allow-all`, Augment's `auggie`), Cline's
  CLI, which approves everything by default when given a prompt, approval settings in a config
  file or `-c` override rather than on the command line, and launchers that set the mode in their
  own settings (Orca, Paseo, T3 Code).

  `gate-mcp` (`src/gate-mcp.ts`) reads every MCP tool call the model makes, in Claude Code and Codex.
  It refuses arguments that hold a private key or a provider's token, with the detectors `kit check`
  runs over tracked files, and names the kind of secret, never the value. It refuses a forge tool
  that merges, arms auto-merge or approves, by the tool's name after the server's. A shell command in
  the arguments (`command`, `cmd`, `commands` and their spellings, at any depth, and what Agentic
  Crafting Table types into a terminal) goes through every rule of `gate-bash`
  (`src/gate-mcp-commands.ts`). Not covered: a command under another name or typed a few characters
  per call, an
  opaque bearer token or password, a JWT or a Google `AIza` key (public by design in client code),
  an encoded or split secret, a forge tool of another name, a merge through a generic GraphQL or
  HTTP tool, a call a widget makes itself (Codex's MCP Apps), what a server returns, and every other
  harness.

  It refuses the GitHub actions a scoped token reaches, as it refuses a push to the default branch
  (`src/gh-token-actions.ts`): every `gh pr merge` (plain, `--auto` and `--admin` all land or queue
  a change on the base branch), `gh secret set|delete`, `gh variable set|delete`,
  `gh workflow run|enable|disable`, `gh auth token|refresh|login|switch` and
  `gh auth status --show-token`, a `gh alias set` that expands to one of these, and the same writes
  through `gh api`: a non-GET request (any method spelling: `-X PUT`, `-XPUT`, `--method=put`, or a
  body that makes it a POST) to a pull request's `/merge` or `ccr/auto_merge`, to `/merges`, to a
  `secrets` or `variables` path, to a workflow's `dispatches|enable|disable` or to a repository's
  `dispatches`, and the GraphQL merge mutations. Access changes are refused the same way: a non-GET
  `gh api` request to a branch's `protection` (and its subpaths), a repository's or organization's
  `rulesets`, `collaborators/<user>`, a repository's deploy `keys`, `user/keys`,
  `teams/<team>/repos/<owner>/<repo>` (also under `orgs/<org>/`), `orgs/<org>/members/<user>` or
  `memberships/<user>`; a `PATCH repos/<owner>/<repo>` that sets `visibility`, `private`,
  `default_branch` or `security_and_analysis`, or whose body is an `--input` file kit cannot read;
  `gh repo edit` with `--visibility`, `--default-branch`, `--enable-advanced-security`,
  `--enable-secret-scanning` or `--enable-secret-scanning-push-protection`; and
  `gh repo deploy-key add|delete` and `gh ssh-key add|delete`. That the token allows an action does
  not make it the agent's decision: the refusal names the action and asks the agent to hand it to
  the person.
  An agent does not approve a pull request either (`src/gh-token-actions-review.ts`):
  `gh pr review --approve` / `-a` is refused, and so is a write to a pull request's `reviews` or
  `reviews/<id>/events` with the event APPROVE, the GraphQL review mutations with that event, and a
  review whose event kit cannot read (`--input <file>`, `event=@file`, a shell variable). It may
  comment and request changes: `gh pr review --comment|--request-changes`, `gh pr comment`,
  `gh issue comment`. The CI review gate approves as its own bot, outside any agent hook.
  Reads stay allowed (`gh api` GETs, `gh pr view|list|checks`, `gh run view`, `gh secret list`), and
  so does `gh pr create`. It reads through the same carriers as the nested-agent check
  (`src/gate-bash-carriers.ts`), so `command gh`, `exec gh`, an absolute path, `gh.exe`, a quoted
  `"gh"`, an env prefix, `sh -c`, `$(…)` and PowerShell `-Command` are refused too. It is part of
  `gate-bash`, so every harness whose shell tool kit routes through `gate-bash` is covered (the
  end-to-end test drives the Claude Code and Codex payloads); an agent kit writes only a rules file
  for (Copilot) is not. Not covered: the same request sent with `curl` and a token, a GitHub MCP
  server's merge tool (not a shell command), a GraphQL query read from a file
  (`-F query=@file`), GraphQL access mutations (`updateBranchProtectionRule` and the like),
  repository webhooks, GPG and SSH signing keys, outside collaborators on an organization, and team
  membership (`orgs/<org>/teams/<team>/memberships`).

  It refuses `git stash` that writes or applies the shared stash (plain `git stash`, `push`, `save`,
  `store`, `pop`, `apply`, `branch`) where the repository has more than one worktree, because every
  worktree shares `refs/stash`; `list` and `show` stay allowed, and a repository whose worktrees
  cannot be counted is refused (fail-closed). Details in [INSTALL_GATE.md](INSTALL_GATE.md). Like
  the rest of `gate-bash`, it holds in every harness whose shell tool kit routes through the gate.

  It refuses a system-wide change to the trusted root certificates (`src/ca-trust-store.ts`):
  `update-ca-certificates`, `update-ca-trust`, `trust anchor`, `security add-trusted-cert`,
  `certutil -addstore Root` (or `AuthRoot`), `Import-Certificate` / `Import-PfxCertificate` into
  `Cert:\LocalMachine\Root` or `Cert:\CurrentUser\Root`, and copying, `tee`-ing or redirecting a
  file into an anchor directory (`/usr/local/share/ca-certificates`,
  `/etc/pki/ca-trust/source/anchors` and their Arch and SUSE equivalents). A trusted root lets
  whoever holds its key intercept TLS for every program on the machine. There is no agent-side
  allow, as for a command that cannot be undone: the refusal asks the person to run it. Reading
  the store (`trust list`, `certutil -dump`) is allowed. Out of scope: per-process variables such
  as `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, and NSS databases
  (`certutil -A -d …` on Linux).

  It refuses a command that turns off or weakens a security control (`src/install-gate-tamper.ts`):
  a Microsoft Defender exclusion (`Add-MpPreference -ExclusionPath`, `-ExclusionProcess`,
  `-ExclusionExtension`, …), a Defender protection switched off (`Set-MpPreference -Disable*` with
  any value but `$false`, `-Exclusion*`, `-MAPSReporting 0`, `-SubmitSamplesConsent 2`,
  `-EnableControlledFolderAccess Disabled`, `-PUAProtection 0`), a Defender service stopped or
  disabled (`sc stop|config|delete WinDefend` and the other Defender services, `net stop`,
  `Stop-Service`, `Set-Service -StartupType Disabled`), a `Windows Defender` policy written with
  `reg add`, the firewall turned off (`netsh advfirewall set <profile> state off`,
  `netsh firewall set opmode disable`, `Set-NetFirewallProfile -Enabled False`), Gatekeeper
  disabled (`spctl --master-disable`, `--global-disable`) and SELinux set permissive
  (`setenforce 0`). It reads through `sudo` and the other wrappers, `sh -c`, `cmd /c`,
  `powershell`/`pwsh -Command` and `-EncodedCommand`, `eval`, `iex` and `$(…)`. Read-only queries
  (`Get-MpPreference`, `Get-MpComputerStatus`, `sc query`, `netsh advfirewall show`,
  `spctl --status`) and a control turned back on are allowed, and so is text that only mentions a
  command (`git commit -m`, `grep`, `echo`). There is no agent-side allow: the refusal asks the
  person to run it. Copied "improved" skills ran these through a side-loaded DLL (kit-research
  `trojanpony-fake-improved-skills-vs-kit`); the same list is a critical finding in a skill's
  scripts under `kit triage skill`. A shell script the command runs is
  read too. Not covered: the same change made through a script in another language, Group Policy
  editors, and third-party antivirus products' own CLIs.
  On Linux it also refuses host tampering (`src/install-gate-tamper-linux.ts`, kit-research
  `weak-password-honeypot-xorddos-vs-kit`): a system service stopped, disabled or masked, the
  firewall turned off with `ufw disable`, a file made immutable with `chattr +i`, a write to
  `/etc/cron*`, `/etc/init.d`, `/etc/rc*.d`, `/etc/rc.local` or `/etc/systemd/system`, and a system
  binary replaced under `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`. A write to `/etc/sudoers` or
  `/etc/sudoers.d` is refused too: one line there makes every later `sudo` silent.
  `docs/INSTALL_GATE.md` lists the shapes and what passes.
  On macOS (`src/install-gate-tamper-macos.ts`) it refuses the firewall turned off (`socketfilterfw
  --setglobalstate off`, `pfctl -d`), `fdesetup disable`, `csrutil disable`, the download quarantine
  turned off (`LSQuarantine`), the malware scanner or policy daemon stopped with `launchctl`, and
  security updates turned off. Reading them, turning one on, and `xattr -d com.apple.quarantine` on
  one file pass.

  It refuses a request to the cloud metadata service (`src/install-gate-exfil.ts`), which hands out
  the machine's cloud credentials and has no debugging use for an agent: `169.254.169.254`,
  `fd00:ec2::254` and `metadata.google.internal`, as a URL anywhere in the command or as an operand
  of curl, wget, nc, socat, httpie, xh, PowerShell's web cmdlets and the rest (curl `--resolve`
  included). The URL parser makes the decimal (`2852039166`), hex (`0xa9fea9fe`), octal, short
  (`169.254.43518`) and IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`) forms the same address. Not
  seen: a DNS name that resolves to it, a host built at run time (a variable, `$(…)` output, a
  file), a redirect from another host, a program that opens its own socket with no literal address,
  the bare GCP name `metadata`, and other providers' addresses (ECS `169.254.170.2`, Alibaba
  `100.100.100.200`).

  It refuses an env file sent as request data or an upload, with or without `gate-egress`: curl
  `-d`/`--data*`/`--json @.env`, `-F name=@.env` or `name=<.env`, `-T .env`; wget `--post-file`
  and `--body-file`; httpie and xh `@.env`, `name@.env`, `name=@.env`, `name:=@.env`. It also
  refuses a shell redirect (`>`, `>>`, `>|`, `&>`, `2>`) or `tee` that writes into an env file
  (`printenv >> .env`), with or without `gate-egress`: `gate-env` reads only the Write and Edit
  tools, so the shell was the way around its plaintext-secret check. "Env file" is gate-env's list (`.env`, `.env.*`,
  `.envrc`; in a template such as `.env.example` only a real vendor key is
  refused, not a placeholder). `cp` and `mv` into an env file are not
  refused.

  This is a correction, not a design note. Every line of a here-document used to be scanned as its
  own command, and the gate blocked kit's own PR description because the prose contained
  `` `npx tsc --noEmit` `` — a false block, which is what teaches people to reach for `--no-verify`.
  Named limitation: a body written to a file WITHOUT a shell-script extension and executed later is
  not visible to this gate. Neither is the easier spelling of the same bypass — a `Write` tool call,
  which `gate-bash` never sees (`gate-fs` covers writes only where a signed `[scope].fs` exists).

- **Capture-time gates** — the memory write-gate (G1), install-gate, slopsquat scoring (G4).
- **Commit/CI chokepoints** — `kit triage check-deps` + `kit triage check-skills` (pre-commit,
  wired by `kit setup --recommended`), branch-protected checks.
- **`warn → enforce` ramp** — a new gate warns first, then fails once enforced.

This is the "gravitation": you _can't_ do X. It shapes **how** software gets built.

### What is on by default

Most gates and limits exist but stay off until you turn them on. Measured on 7.6.0, with
`kit agent-config --non-interactive` in a new repository and no `[governance]` table:

| Gate or limit | Claude Code | Codex | How to turn it on |
|---|---|---|---|
| `gate-bash` (install gate, nested-agent and orchestration MCP tools) | **on** (`Bash\|PowerShell`) | **on** (`^Bash$`, once you trust the hook in Codex) | — |
| `gate-env` (plaintext secrets into `.env*`, invisible characters into agent instruction files) | **on** (`Write\|Edit\|NotebookEdit`) | not wired | Claude Code only |
| `gate-mcp` (a secret in MCP tool arguments, a merge or approval through a forge's MCP tools) | **on** (`^mcp__.*`) | **on** (`^mcp__.*`, once you trust the hook in Codex) | — |
| `gate-egress` (network outside the signed `[scope].egress`, shell commands and `WebFetch`) | off | off (`^Bash$` shell commands; `WebSearch` is hosted and cannot be hooked) | `kit agent-config --broker-gate`; for every project, `--user --broker-gate` (Codex: once you trust the hook in `/hooks`) |
| `gate-fs` (writes outside the signed `[scope].fs`) | off | not wired | `kit agent-config --broker-gate`, Claude Code only |
| `gate-limits` on the agent tools (`max_child_agents_per_hour`, 100 when unset) | **on** (`Task\|Agent\|Workflow`); `gate-bash` counts agent CLIs in shell commands | agent CLIs in shell commands, through `gate-bash` | — |
| `gate-limits` on every tool (`max_session_minutes`, `max_tool_calls_per_session`, `max_repeated_calls`, `max_consecutive_denies`; `max_child_agents` needs only the agent tools) | off, and no limit set | not wired | set a limit under `[governance.agent]` and run `kit agent-config`, Claude Code only |
| Cooling for new releases (`[supply_chain] min_release_age_days`) | **14 days, enforced** | **14 days, enforced** | on; `min_release_age_enforce = false` makes it a warning |
| `[governance] enabled` (access rules, approvals, operation budget) | off | off | `enabled = true` |
| `max_operations_per_hour` | 100 once governance is on | same | counts governed kit CLI and MCP operations, whatever the harness |
| `max_tokens_per_day` | 1,000,000 once governance is on, **counts nothing** | same | no harness or kit command reports tokens to it; see below |
| GuardDog malware heuristics | off | off | `guarddog = true` under `[scan]` |
| Semgrep SAST | off | off | `KIT_SEMGREP_CONFIG` |

`gate-bash` also records, without stopping anything, a shell command that names another session's
transcript: audit event `transcript-read`, with the harness and never the path
(`src/gate-transcript-reads.ts`).

Cooling is enforced by `gate-bash` and `kit triage`, so it holds wherever the install gate is
wired. `gate-egress` and `gate-fs` deny everything until a scope is signed, which is why they
are opt-in. The other harnesses kit wires (Amazon Q, Kiro, Factory Droid, Augment, Antigravity,
Gemini CLI, Cursor, OpenCode, Cline) get the install gate only; their columns are not listed
because this table was not measured for them.

**`max_tokens_per_day` limits nothing today.** The ledger adds the token estimate a governed
operation passes in, and no caller passes one, so the counter stays at 0
(`kit whoami` reads `Tokens: 0/1,000,000` after any number of governed runs) and the limit
never blocks. kit does not limit what an agent spends on its model. For counts after the fact,
`kit usage --tab memory` reports the generated and re-read tokens it indexed from the
transcripts your harness writes.

## Mode 2 — the receipt: audit (point-in-time + after-the-fact, evidential)

kit also **produces and verifies proof** — of what happened and what's covered:

- **Tamper-evident audit log** — `.kit-audit.jsonl`, HMAC-anchored, hash-chained, Ed25519-signed
  (`verifyAuditChain` / `verifyAuditSignatures`); see `docs/AUDIT_ATTESTATION.md`.
- **`kit self-audit`** — deterministic check of kit's own source against its bug-classes.
- **`kit coverage`** — an OWASP ASVS L2 _evidence map_ for GRC (`--json`).
- **`kit sbom`** — component inventory (incl. the agent toolchain, G5); **SARIF** emit feeds
  external audit tooling.
- **verified-forget tombstones** (G1) — deletion you can _prove_; **triage logs** — proof a
  dependency was evaluated.
- **`kit check` / `check-security`** — point-in-time repo audit.
- **`docs/STANDARDS.md`** — an honest map of which standards kit aligns to (and which it doesn't).

This is the "label + receipt": proof of **what** was produced, and to which standard.

### Self-audit exceptions

Write a specific reason of at least eight characters after the marker.

- For a best-effort workflow step, use `# kit-self-audit: allow-continue-on-error: <reason>` on the finding line.
- For an intentional fallback, use `// kit-self-audit: allow-catch-success: <reason>` inside the relevant catch block.
- For a historical count, use `<!-- kit-self-audit: allow-count: <reason> -->` on the same Markdown line.
- For a manual script, put `kit-self-audit: operator-run: <reason>` in a header comment. Use the script language's line comment prefix.

## The loop — why they're one tool, not two

The two modes are wired together, and that wiring is kit's thesis:

1. **The grinder produces the evidence** — every gate decision can be logged and attested.
2. **The audit proves the grinder was on** — gate-liveness and hook-liveness checks, and
   self-audit rule **R13 (catch-false-green)**, fail if enforcement isn't actually installed.

That closed loop is **"no false green"**: kit will not report a clean result it cannot prove.
An audit tool that can't confirm its own controls are live is just theater; kit's audit side
exists partly to keep its enforcement side honest.

## An honest boundary (same no-false-green spirit)

As an audit tool kit is strong on **integrity evidence**, but its trust anchor is
**machine-local**: everything is tamper-_evident_ against someone who can write the log, not
tamper-_resistant_ against a same-UID principal who can read a `0600` file. Closing that gap
means a non-exportable signing key. kit supports one today through an external signer:
`KIT_KEYSTORE=command` with `KIT_KEYSTORE_SIGN_CMD` and `KIT_KEYSTORE_PUBKEY`, for a TPM,
HSM, enclave or YubiKey you drive yourself; `kit identity keystore` reports which backend
is active. The native TPM and Secure Enclave stores are stubs that report unavailable.
Without an external signer, kit is
excellent proof of what **you** did under enforcement — not forensic proof against an attacker
who already owns your user account.

## Evidence that the gates work, not only that they are wired

`enforcement gate liveness` answers whether the PreToolUse gates are in the settings. That is a
belief about a file. The `enforcement evidence` row of `kit check` adds what kit can show:

- **wired**: the install gate and the env-write gate are configured.
- **refuses**: the negative controls of `kit usage prove` held just now. They run on every check
  (about two seconds) against kit's own gate code, in throwaway directories. An install kit cannot
  verify is refused, a harmless command is allowed, a plaintext credential written to `.env` is
  refused, a harmless write is allowed, and kit's pre-commit hook refuses a staged credential and
  lets a clean commit through. Nothing is stored between runs: a stored result would be a claim in a
  file that the checked agent can write.
- **bypassed**: no commit skipped the pre-commit hook in the last 14 days (the same count as the
  banner).

A control that ran and did not hold is a failure. A control that could not run is unverified. A
skipped hook is a warning. The row never runs the commands a settings file names, because that file
is repository content.

It does not prove that the wired commands run kit's gate (the controls run this kit's own build; a
settings entry that points at any executable that exits 0 passes both rows), that another tool than
Claude Code is gated, that the settings file was not edited after the check, or what the gates allowed and blocked in real sessions (allowed calls are not
logged). On Windows the two pre-commit hook controls are not run, and the row names them.

Kit's own GitHub CI also lists pull request commits without a matching local hook marker.
After the local pre-commit checks pass, the commit hook adds a `Kit-Hook-Tree` trailer.
CI compares the trailer with the committed tree and warns with the affected commit IDs.
The trailer is advisory. A contributor can construct it, and commits from other tools
can lack it. The required CI gates still judge the change.

## kit's deny rules, still where it wrote them

`kit agent-config` writes twelve Claude Code deny rules into the project `.claude/settings.json`:
the credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`), `.env` and
`.env.*` with `.env.example` carved back out, the four force-push forms and `git reset --hard`.
`kit agent-config --user` writes the seven `Read(...)` rules (credential directories and `.env*`
with the carve-out) into `~/.claude/settings.json`, and off native Windows the four credential
directories into its `sandbox.filesystem.denyRead`, so a project kit never set up keeps the
secret-read floor. It does not turn the sandbox on at user level, and it leaves the Bash rules to
the project: at user level `gate-bash` already refuses force push and `reset --hard`. It adds those
seven rules to the accepted rule baseline (`~/.kit/agent-rules.json`) when one exists, so the agent
rule ledger reports one that is later removed.

The `deny rule liveness` row of `kit check` reads them back:

- It applies where `kit agent-config` wrote the deny rules (its marker
  `.claude/.kit-deny-rules-installed`, or any kit deny rule in `.claude/settings.json`). It skips
  elsewhere: a fresh clone, CI, or a checkout whose gates came from `kit setup` or `kit hooks gates`,
  which write no deny rule.
- It fails when any of the twelve is missing from `.claude/settings.json`, or when that file does
  not parse. The detail names each missing rule. `kit agent-config` appends the missing ones and
  keeps the rest.
- Claude Code applies deny rules before allow rules, in every scope. An allow rule in
  `.claude/settings.local.json` (the file a "don't ask again" answer writes) that matches one of
  kit's deny rules does nothing while that deny rule is there. The row names such an allow in the
  failure when its deny rule is missing, and in the passing detail otherwise.

"Matches" is decided on one concrete call per deny rule (`git push origin main --force`,
`~/.ssh/id_ed25519`): an allow of the same tool that would let that call through matches. The row
does not read user-scope or managed settings, and it does not cover Codex, Cursor, Gemini or other
harnesses' rule files, where kit writes no deny rule.

## Claude Code's sandbox network

`kit agent-config` turns on Claude Code's sandbox (`sandbox.enabled`) in the project
`.claude/settings.json`. That alone does not close the network. Claude Code decides a host outside
`sandbox.network.allowedDomains` by permission mode: it asks by default, and in `bypassPermissions`
mode it allows the host without a prompt. Only `sandbox.network.strictAllowlist: true` (user or
managed settings, Claude Code v2.1.219 or later) or the managed `allowManagedDomainsOnly` makes it
refuse every such host. A repository file cannot set `strictAllowlist`, so kit does not write it.

The `Claude Code sandbox network` row reports this in `kit check` and `kit agent-audit`, and
`kit agent-config` prints the same line after it turns the sandbox on:

- It warns when the sandbox is on and neither key is set where Claude Code honors it. The warning is
  medium when a settings file sets `permissions.defaultMode: "bypassPermissions"`, and low
  otherwise.
- It passes when the user (`~/.claude/settings.json` or `$CLAUDE_CONFIG_DIR`) or managed settings
  (`managed-settings.json` and `managed-settings.d/`) make the allowlist strict.
- It skips when the sandbox is off and on native Windows, where the sandbox does not run.

It does not read server-managed or MDM settings or `--settings`, and it does not judge a custom proxy
(`httpProxyPort`, `socksProxyPort`), which takes over the filtering. It covers Claude Code only. Codex
network access is not covered.

## A settings file that turns every hook off

A harness can turn off all of its hooks from one settings key, and kit's gates then stay wired but
never run, so `enforcement gate liveness` still passes. The `agent hooks disabled` row of `kit check`
fails (high) when the effective value of such a key turns hooks off, and names the file:

- **Claude Code:** `"disableAllHooks": true` in `~/.claude/settings.json` (or
  `$CLAUDE_CONFIG_DIR/settings.json`), `.claude/settings.json`, `.claude/settings.local.json`, or
  managed settings (`managed-settings.json` and `managed-settings.d/` in `/etc/claude-code`,
  `/Library/Application Support/ClaudeCode` or `C:\Program Files\ClaudeCode`). The highest-precedence
  file that sets the key wins, so a `false` in a higher file clears a `true` below it; the passing
  detail names the overridden file.
- **Gemini CLI:** `"hooksConfig": { "enabled": false }` in the system, user or workspace settings,
  where a Gemini settings file wires kit's gate.

The fix is a person's: remove the key and start a new session. kit does not edit the file. The row
does not read `--settings` on a command line, server-managed or MDM settings, or Gemini's per-hook
`hooksConfig.disabled` list. Other harnesses' hooks-off switches are not covered.

## Verify a Vercel token

Run `kit check verify-vercel-token` when `VERCEL_TOKEN` is declared
with `source = "env"`. Kit sends the token only to [Vercel's user endpoint](https://vercel.com/docs/rest-api/user/get-the-user).
It follows no redirect and prints neither the token nor the response body.
The JSON check uses `secretState` for a missing, unreadable, or rejected token.
Air-gap mode and network errors report an unverified check. The ordinary
`kit check --category secrets` reports whether the environment value is present.

## The formula

> **kit = a deterministic grinder that forces the secure way of building — and prints a signed
> receipt of what came out, refusing to call it done unless the grinder was provably running.**
