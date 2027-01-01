/**
 * What `gate-bash` tells the agent to do after a refusal.
 *
 * kit-research `human-needs-genie-needs-vs-kit` (A1, Plan 7) ran a 25-command session through the
 * gate: 10 calls were refused and 5 of those sent the agent to the person, among them a push to
 * `main`, where the agent could push a branch and open a pull request itself. Each refusal costs
 * the person attention only when nothing the agent can do is safe.
 *
 * So every refusal names its class (`BashGateVerdict.refusal`, set where the refusal is made), and
 * every class here chooses one next step: `agent`, a concrete action the agent takes itself, which
 * `gate-bash` prints after the reason; or `person`, why no agent action is safe, in which case the
 * reason itself asks for the person. `NEXT_STEPS` is typed over every class, so a new kind of
 * refusal does not compile until it chooses, and `src/install-gate-next-step.test.ts` drives one
 * command per class through the compiled CLI, so a class without a probe fails the suite.
 *
 * This chooses wording only. It adds no ADR-0010 `ask` decision: every refusal is still a deny.
 */

/** The agent's own next step, or why the person is asked instead. */
export type NextStep = { readonly agent: string } | { readonly person: string };

/** `gate-bash`'s advice for a refusal of code nobody has triaged; kept word for word from before. */
const TRIAGE = "Triage it first: `kit triage …`, or install via `kit pkg <eco>:<name>`.";

export const NEXT_STEPS = {
  // A registry target, a release binary, a skills folder, an unresolvable or package-less install.
  "untriaged code": { agent: TRIAGE },
  "untriaged install scripts": {
    agent:
      "Triage it first (`kit triage npm <name>` for each package it names; download a " +
      "remote script, read it, then run the file), or run the install with `--ignore-scripts`.",
  },
  // A Skills CLI source whose skills failed `kit triage skill`, or that kit could not fetch or name.
  "unread skill files": {
    agent:
      "Read what kit found. Pick only the skills you need with `--skill <name>` (or name them after " +
      "`skills update`), and run it from the project folder; kit reads just those.",
  },
  "install-script grant": {
    agent:
      "Approve one package at a time with `npm approve-scripts <pkg>`, which the gate triages.",
  },
  "git hook bypass": {
    agent: "Drop the flag, run the command again and fix what the hook reports.",
  },
  "stash shared by worktrees": {
    agent:
      "Commit to a WIP branch instead (`git switch -c wip/<name>` and `git commit`), use " +
      "a separate worktree, or copy the file aside and restore it with " +
      "`git show origin/main:<path> > <path>`. `git stash list` and `git stash show` stay allowed.",
  },

  // Commands that cannot be undone (install-gate-irreversible, install-gate-cloud, install-gate-data).
  "force push": {
    agent:
      "Push the rewritten history to a new branch (`git push origin HEAD:<new-branch>`) " +
      "and open a pull request from it (`gh pr create`).",
  },
  "push to the default branch": {
    agent:
      "Push a branch (`git push origin HEAD:<topic-branch>`), then open a pull request " +
      "into the default branch (`gh pr create`, or " +
      "`gh api repos/<owner>/<repo>/pulls -f head=<topic-branch> -f base=<default-branch>`).",
  },
  "push whose target branch cannot be read": {
    agent:
      "Name the branch in the push (`git push origin HEAD:<topic-branch>`) and open a " +
      "pull request from it.",
  },
  "reaches a host other than origin's": {
    agent:
      "Push the branch to origin (`git push origin HEAD:<topic-branch>`) and open a pull " +
      "request there. Another host is the person's: they declare it in `.kit-profile.toml` " +
      "[scope].egress and re-sign (`kit profile sign`), or run the command themselves.",
  },
  "discards uncommitted work": {
    agent:
      "Keep the work first: commit it on a branch (`git switch -c wip/<name>`, then " +
      "`git commit`) or copy the files aside. Then undo one file with `git restore <path>` or one " +
      "commit with `git revert <commit>`; a clean worktree goes with `git worktree remove`.",
  },
  "deletes untracked files": {
    agent:
      "List them with `git clean -n`, then delete the build output you mean by its path " +
      "(`rm -rf dist`).",
  },
  "deletes stashed work": {
    agent:
      "Leave the stash in place; `git stash list` and `git stash show` read it, and an " +
      "entry costs nothing to keep.",
  },
  "deletes an unmerged branch": {
    agent: "`git branch -d <branch>` deletes a branch once it is merged; leave an unmerged one.",
  },
  "recursive delete of what cannot be rebuilt": {
    agent:
      "Delete the specific paths you mean inside the repository (`rm -rf dist " +
      "node_modules`), never `/`, `~`, `.`, `..` or a `.git` directory.",
  },
  "overwrites a disk": {
    person: "an overwritten disk does not come back, and kit cannot see what is on it",
  },
  "production deploy": {
    // Nothing the agent can run reaches production more safely: a preview deploy also leaves the
    // machine (ADR-0012, refused as "deploy (preview)"), and kit cannot see whether a rollback exists.
    person: "a production deploy reaches users at once, and kit cannot see a way back",
  },
  "deploy (preview)": {
    // The owner's choice (2026-12-13, kit-research `100x-engineer-skill-vs-kit`): a preview leaves
    // the machine like a production deploy (ADR-0012), so it is the person's decision. The hook asks
    // them (2026-12-26, `gate-ask-policy`); this is the refusal everywhere else.
    person: "a preview deploy publishes the build at a URL outside the machine",
  },
  "app store submission": {
    // ADR-0012 class 4 (the owner, 2026-12-21): a validate-only run is no smaller form of it.
    person:
      "a submitted build goes to a store's review or its testers, and only the store account can stop it",
  },
  "package publish": {
    // A dry run checks the package but publishes nothing, so it is not the step that was asked for.
    person: "a published version is public at once, and a registry may refuse to take it back",
  },
  "cloud resource deletion": {
    // There is no smaller form of a deletion; the resource and its data do not come back.
    person:
      "deleted cloud resources and their data do not come back, and the repository cannot recreate them",
  },
  "creates a long-lived cloud key": {
    // A short-lived one is the person's to set up too: which role it may take is an access decision.
    person: "a cloud key works from anywhere until someone deletes it, whoever holds it",
  },
  "changes who can access the cloud account": {
    person: "who administers the cloud account is the owner's decision",
  },
  "data deletion": {
    // A drop, reset or flush has no smaller form; a local database (localhost, a socket) passes.
    person:
      "dropped, emptied or reset data comes back only from a backup, and kit cannot see whether one exists",
  },
  "infrastructure change with approval skipped": {
    agent:
      "Run `terraform plan` and hand the plan to the person, who applies it; the change " +
      "itself is theirs to approve.",
  },

  // GitHub actions the session's token reaches (gh-token-actions).
  "merges into the base branch": {
    agent:
      "Leave the pull request open and report that it is ready (`gh pr checks <n>`, " +
      "`gh api repos/<owner>/<repo>/pulls/<n>`); the person merges it.",
  },
  "approves a pull request": {
    agent:
      "Say what you found in a comment (`gh pr review <n> --comment --body-file <file>`, or " +
      "`--request-changes`; through `gh api`, name the event with `-f event=COMMENT`); the " +
      "approval is the person's.",
  },
  "reads or replaces the GitHub token": {
    agent:
      "Run the `gh` or `gh api` call you need directly; gh sends the session's token " +
      "itself, so the agent never prints, refreshes or replaces it.",
  },
  "reads a forge token": {
    agent:
      "Run the `git`, `gh` or `glab` command that needs the token directly, or pass it as " +
      "`$GH_TOKEN` inside the command that sends it; each reads the token itself, so the agent " +
      "never prints it.",
  },
  "prints a vault secret": {
    agent:
      "Give the value to the program that needs it without printing it: `op run -- <command>`, " +
      "`doppler run`, `infisical run` or `ksm exec`, a pipe into a flag such as `--password-stdin`, " +
      "or `NAME=$(<the read>) <command>`. To test that it exists, send the output to /dev/null.",
  },
  "reads a credential store": {
    agent:
      "Run the command that uses the key or credential directly (`ssh -i`, `git`, `aws`, " +
      "`gcloud`, `az`, `kubectl`); each reads it itself, so the agent never prints or copies it.",
  },
  "reads wallet key material": {
    agent:
      'Test that the variable is set without printing it (`[ -n "$PRIVATE_KEY" ] && echo set`), or ' +
      "read the public address (`cast wallet address`, `solana address`); the key stays out of the transcript.",
  },
  "moves value": {
    // A test network counts too: kit cannot see which network a name or an alias reaches.
    person:
      "a transfer or a signature cannot be taken back; the spending limit belongs at the signer, not here",
  },
  "changes a secret": {
    // An agent that writes a secret decides what every workflow run receives; reading it is refused too.
    person: "a secret reaches every workflow that runs, and kit cannot see what it replaced",
  },
  "changes a configuration variable": {
    // Variables steer workflows and deploys like secrets do, in plain text.
    person:
      "a configuration variable steers every workflow that reads it, and kit cannot see what it replaced",
  },
  "runs or switches a workflow": {
    // A workflow runs with the repository's secrets and may deploy or publish; switching one off
    // removes a check. Pushing a commit to a pull request reruns its checks without this.
    person: "a workflow runs with the repository's secrets and may deploy, publish or stop a check",
  },
  "changes who can access or change the repository": {
    // Access is the owner's decision; a change can lock people out or let others in.
    person: "who can access or change the repository is the owner's decision",
  },

  "deletes or hands over a repository or release": {
    // Issues, stars and forks go with a repository, and a published release has users.
    person: "a deleted repository or release cannot be put back as it was",
  },

  // Changes to the machine's own security (ca-trust-store, install-gate-tamper, install-gate-persistence).
  "installs a remote-access agent": {
    // Remote access hands control of the machine to someone outside the session (install-gate-remote-access).
    person: "a remote-access agent gives someone outside the session control of the machine",
  },
  "container with full access to the machine": {
    agent:
      'Run it without that option and mount only the project folder (`-v "$PWD":/work`). If the ' +
      "task cannot be done that way, give the person the command and say why it needs the machine.",
  },
  "changes trusted root certificates": {
    // A trusted root intercepts TLS for every program on the machine; no project needs it changed.
    person: "a trusted root reaches every program on the machine, not only this project",
  },
  "weakens a security control": {
    // Antivirus, firewall, OS security settings, services and boot files protect the whole machine.
    person:
      "the control protects the whole machine, and the agent's task does not need it weakened",
  },
  "signs kit's own scope": {
    // The signature is what lets kit trust the scope and the policy (profile/sign.ts).
    person: "the person reviews the scope or policy change and signs it in their own terminal",
  },
  "switches to production": {
    // The switch is the person's own decision (owner, 2026-12-22): no other command reaches it.
    person: "production credentials are unlocked by the person, in their own terminal",
  },
  "installs persistence": {
    agent:
      "If a scheduled or start-up job is needed, propose it to the person with the exact " +
      "command and why; kit does not let an agent install persistence.",
  },

  // Other agents (nested-agent-bypass, orchestration-mcp-tools).
  "nested agent with approvals off": {
    agent:
      "Run it with its approvals on (the setting named above), or do the work in this session.",
  },
  "answers a permission prompt": {
    agent:
      "Leave the prompt to the person and go on with other work, or refuse it with a reason " +
      "(`orca orchestration deny --dispatch <id> --prompt <id> --reason <why>`).",
  },
  "nested agent through an MCP tool": {
    // The MCP tool takes no setting that keeps the nested agent's approvals on.
    person: "the MCP tool starts the agent with no approvals kit can turn on",
  },

  // Secrets leaving the machine (install-gate-exfil).
  "cloud metadata service": {
    // The metadata service hands out the machine's cloud credentials; no task needs the agent to read them.
    person: "the metadata service hands out this machine's cloud credentials",
  },
  "env file sent as data": {
    // The env file's contents are the project's secrets; there is no safe subset to send.
    person: "an env file holds the project's secrets",
  },
  "credential store sent as data": {
    // A forge token or an SSH private key has no safe subset to send either.
    person: "the file holds this machine's forge or SSH credentials",
  },
  "env file written through the shell": {
    agent:
      "Write env files with the Write/Edit tools, which gate-env checks for plaintext " +
      "secrets, or use `kit secrets`.",
  },

  // Commands kit cannot read before they run (install-gate-refusals).
  "unreadable MCP server": {
    agent:
      "Give the command after `--` (or valid JSON with a string `command` and " +
      "`args`) so its package can be triaged.",
  },
  "remote MCP server": {
    // A remote server runs elsewhere: no rewrite of the command gives kit code to triage.
    person: "a remote MCP server runs on another machine, so kit has no code to triage",
  },
  "piped payload": {
    agent: "Write it to a file and read it first, or install from a source kit can triage.",
  },
  "computed command in inline code": {
    agent:
      "Write the command as a literal string in the code, or run it directly as its own shell " +
      "command, so kit can read it.",
  },
  "wrapper option": {
    agent: "Use explicit command arguments without this wrapper option.",
  },
  "script the command writes first": {
    agent:
      "Write the script in one command (or with the Write tool) and run it in the next, so kit reads " +
      "the text that runs; or run its commands directly.",
  },
  "source configuration": {
    agent: "Remove the source configuration to use the default registry, which the gate triages.",
  },
  "foreign source": {
    // Package triage reads only the default registry; nothing the agent runs makes this source read.
    person: "package triage does not read this source, so kit has no reading of what installs",
  },
  "unsupported repository source": {
    agent:
      "Install the package from its registry, which the gate triages, or name the " +
      "repository as an unambiguous GitHub source.",
  },
  "command substitution": {
    agent:
      "If you meant it literally, use single quotes, or pass the text via a file (e.g. " +
      "`git commit -F <file>`). If you meant to run it, run it as its own command so kit can see " +
      "what installs.",
  },

  // Refusals `kit gate-bash` makes before the install gate (commands/gate.ts).
  "unreadable tool call": {
    // kit cannot read what the call would run, so no rewrite by the agent is known to be safe;
    // the payload shape is a harness or kit setup gap. (Two Cline-shaped forms also say which
    // command shape kit reads: install-gate-payload.ts.)
    person:
      "kit cannot read what this call would run, so no rewrite by the agent is known to be safe",
  },
  "unreadable nested command": {
    agent:
      "Run the inner commands on their own, one per call, or write them to a script file the " +
      "person can read and run that file.",
  },
  "changes kit's trail": {
    // The trail records what agents did; an agent changing it would edit its own record.
    person: "kit's trail records what agents did, and an agent may not edit its own record",
  },
  "changes who must approve": {
    // The refusal itself says how to hand the change over (gate-self-edit-approvals.ts).
    person: "who must approve a pull request is not for the agent whose pull request it is",
  },
  "changes the gate's own wiring": {
    // The settings and hook files decide what the gates let an agent do; an agent that changed
    // them would grant itself what the gate refuses.
    person: "the gate's own wiring decides what an agent may do, so the agent may not change it",
  },
  "gate-fire proof": {
    agent:
      "This harmless test command is always refused to prove gate-bash fired. Check the recorded proof with `kit gate-test verify <code>`.",
  },
} as const satisfies Record<string, NextStep>;

/** Every kind of refusal `gate-bash` makes. */
export type RefusalClass = keyof typeof NEXT_STEPS;

/** A refusal's text and its class. */
export interface Refusal {
  reason: string;
  refusal: RefusalClass;
  /**
   * kit reached this class by not knowing something, not by finding the action. A typed command is
   * refused all the same; a script file is warned about (`install-gate-script-rule`).
   */
  unread?: true;
}

/** `reason` as a refusal of `refusal`, or null when there is no reason. */
export function refusalOf(
  reason: string | null | undefined,
  refusal: RefusalClass,
): Refusal | null {
  return reason ? { reason, refusal } : null;
}

/**
 * `reason` followed by the agent's next step for `refusal`, joined by `lead` (". " on one line, a
 * newline on stderr). A `person` class adds nothing: its reason already asks for the person.
 */
export function withNextStep(reason: string, refusal: RefusalClass, lead: string): string {
  const step: NextStep = NEXT_STEPS[refusal];
  if (!("agent" in step)) return reason;
  return `${reason}${lead === ". " && /[.!?]$/.test(reason) ? " " : lead}${step.agent}`;
}
