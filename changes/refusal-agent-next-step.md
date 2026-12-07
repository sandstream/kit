### Changed

- **`gate-bash` refusals name what the agent can do itself before sending it to the person.** A
  push to `main` now says to push a branch (`git push origin HEAD:<topic-branch>`) and open a pull
  request; `--no-verify` says to drop the flag and fix what the hook reports; `git reset --hard`
  says to commit the work on a branch first, then `git restore <path>` or `git revert`; `rm -rf /`
  says to delete the named paths you mean; `gh pr merge --admin` says to leave the pull request
  open and report it ready; a shared `git stash` says to commit on a WIP branch or copy the file
  aside. Every refusal carries its class where it is made (`BashGateVerdict.refusal`), and each
  class in `src/install-gate-next-step.ts` chooses either an agent step or a stated reason for
  asking the person (a production deploy, a package publish, a cloud deletion, a secret, variable,
  workflow or access change, a trusted root, a security control, the metadata service, an env
  file sent as data, kit's own trail and wiring). The class replaces the `triage` flag: "Triage it
  first" is the next step of the "untriaged code" class only. Every refusal is still a deny; no
  `ask` decision is added.
