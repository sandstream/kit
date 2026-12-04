### Added

- **`gate-bash` refuses a nested agent with its approvals off when a container or another host
  starts it.** `docker exec w claude --dangerously-skip-permissions`, `docker run img sh -c 'codex
  exec --yolo …'`, `docker compose exec`, `podman exec … gemini --yolo`, `kubectl exec p -- codex
  exec --yolo` and `ssh host claude --dangerously-skip-permissions` passed with exit 0, as Claude
  Code strings and as Codex argv lists; the nested-agent check now reads through `docker`,
  `podman` and `nerdctl` `exec|run`, `docker compose exec|run`, `kubectl exec|run … --` and
  `ssh <host> <cmd>`. Install triage and the GitHub token actions do not read inside a container.
  Docker-socket mounts and privileged containers still pass (a separate decision). Found by
  kit-research `elastic-agentic-offensive-frameworks-telemetry-vs-kit` (O1).
- **`kit agent-audit` counts a container CLI wildcard as all three trifecta legs.**
  `Bash(docker:*)`, `Bash(docker exec:*)`, `Bash(docker run:*)`, the `podman`, `nerdctl` and
  `kubectl exec|run` forms, and the Codex, Cursor CLI and Gemini CLI rules that map to them were
  labelled narrow; with the daemon reachable they run any command, which is wider than
  `Bash(bash:*)`. `Bash(docker ps:*)` stays narrow. Found by the same note (O2).
