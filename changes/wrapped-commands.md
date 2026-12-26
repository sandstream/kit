### Fixed

- **A refused command stays refused when it is wrapped.** Some commands that kit's gate refuses
  passed inside brackets, a block, `trap '…' EXIT`, `eval` or a second `sh -c`:
  `( sudo rm -rf /etc/claude-code )`, `if true; then rm .kit-audit.jsonl; fi`,
  `sh -c "echo 'git push --force' | sh"`. kit now decides every program a command runs as if it had
  been typed on its own, and a test wraps every refused command of the bypass ledger. Found by
  running that ledger in 28 ordinary wrappings (kit-research `implicit-invariants-prompt-vs-kit`).
- **Two needless stops are gone.** `cd /work && S=/tmp/x; cp a.txt $S/b.txt` is no longer refused as
  a path kit cannot read, and neither is ``git add -A && git commit -m 'never run `git push --force`'``.
