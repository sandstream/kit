### Changed

- **The PreToolUse gates start from a slim entry, `dist/gate.js`, instead of the whole CLI.**
  Every agent tool call ran `kit gate-bash` (and `gate-env`, `gate-egress`, `gate-fs`,
  `gate-limits`) through `dist/cli.js`, which loaded about 750 kit modules before the gate read
  its stdin. `gate.js` loads the gate's own modules only (43 for `gate-env`, 116 for `gate-bash`)
  and turns on Node's compile cache under `~/.kit/cache/node-compile` (Node 22.1 and later; on
  an older Node, or when the cache cannot be read or written, the gate runs without it). It runs
  the same steps and handlers as the CLI, and a new differential test holds the two entries to
  byte-identical stdout, stderr and exit code for allowed, refused and malformed payloads of every
  gate. A fault while loading the gate denies with exit 2. `kit agent-config` now writes
  `node …/gate.js gate-bash` where it wrote `node …/cli.js gate-bash`, and the
  `~/.kit/bin/kit` wrapper sends the gate verbs to `gate.js`; re-run `kit agent-config` to pick
  it up. Hooks that still name `cli.js` keep working. Measured on Linux: median about 4x faster
  per gate call (numbers in `docs/plans/2026-11-26-fast-gate-startup-plan.md`;
  `node scripts/bench-gates.mjs` repeats them). macOS is unverified. Found by kit-research
  `kit-rust-rewrite-vs-kit`.
