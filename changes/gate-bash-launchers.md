### Fixed

- **`gate-bash` reads the command a launcher runs, in every check.** `kit run -- git push --force`,
  `mise exec -- …`, `stdbuf -o0 …`, `doppler run -- …`, `uv run …`, `nix-shell --run '…'`,
  `watch '…'`, `strace …` and about 110 more passed, because only package installs were read behind
  them. An option kit does not know is read with and without a value. The command after the `--` of a
  program kit does not know is read too, except for programs whose words there are data, such as
  `git log -- path`.
- `kit run -- bash <<EOF` is read as the commands it holds, as `sudo bash <<EOF` already was.
- A command of 98,000 characters made of `kit run -- ` or `switch -- ` takes about a second. The
  first did not finish in 25 seconds. More than 32 launchers inside each other are refused.
- `timeout 5 rm .kit-audit.jsonl`, and the same behind `nice`, `unbuffer` or `xargs`, is refused as a
  change to kit's trail.
