# kit commands

> Complete reference for every `kit <subcommand>`. Pair this with `docs/THREAT_MODEL.md` (what data flows where) and `docs/DATA_FLOW.md` (exact reads/writes per op).

> Exit codes, read-only mode and `kit run` child execution are in [CLI_RUNTIME.md](CLI_RUNTIME.md).

> **Machine-readable surface:** `contracts/kit.opencli.json` describes every
> command with its stability tier (`x-kit-stability`), MCP exposure
> (`x-kit-mcp`), and primary audience (`x-kit-audience`: `human` for
> interactive/setup commands, `harness` for hook stdin protocols like
> `gate-*`/`statusline` that neither humans nor agents invoke directly, or
> `all`). It also carries `x-kit-accepted-flags`, the generated per-command
> allowlist for long flags kit accepts. This list describes dispatch acceptance, not proof of behavior.
> Agents should prefer that contract over parsing this document.
> `x-kit-flags-without-values` lists known flags that reject inline values. Other flags can still lack a value contract.

## Start here

| Command | Effect |
| --- | --- |
| `kit init` | Detect the project's stack and write `.kit.toml`. |
| `kit setup` | Install tools and hooks, log in, fetch secrets, then check. |
| `kit check` | Show the state of tools, services, secrets, hooks, security and tests. |
| `kit fix` | Fix the gaps that `kit check` found. |
| `kit review` | Run every repository gate at once. |
| `kit --help` | List every command. `kit <command> --help` describes one. |

## Commands by area

Each command is described on one page.

| Page | What is there |
| --- | --- |
| [Project and environment](COMMANDS_PROJECT.md) | Set up a project, check it and run it: `kit init`, `kit check`, `kit fix`, environments, deploy keys, local services, packages, `kit insight`. |
| [Code quality](COMMANDS_QUALITY.md) | Review code and enforce house rules: `kit review`, `kit standards`, `kit adr`, the repo map. |
| [Secrets and approval](COMMANDS_SECRETS.md) | Store, rotate and hand out secrets, and approve sensitive work: `kit secrets`, `kit auth`. |
| [Agents and governance](COMMANDS_AGENTS.md) | Set up coding agents and hold them to limits: `kit agent-config`, `kit hooks`, `kit mcp`, `kit governance`, `kit waiting`. |
| [Security](COMMANDS_SECURITY.md) | What the security check looks for, and what you accept: `kit security`, code guardrails, secret findings. |
| [Supply chain](COMMANDS_SUPPLY_CHAIN.md) | Look at dependencies and CI before you trust them: `kit triage`, `kit scan`, `kit gha-audit`, `kit sbom`. |
| [Memory](COMMANDS_MEMORY.md) | Index, search and share what earlier sessions did: `kit memory`. |

## Global flags

| Flag                            | Effect                                                                                     |
| ------------------------------- | ------------------------------------------------------------------------------------------ |
| `--read-only` / `--readonly`    | Refuse project and provider mutations. Also honored as `KIT_READ_ONLY=1` env.              |
| `--non-interactive`             | Skip all confirmation prompts. Required in CI / agent contexts.                            |
| `--env=<name>` / `--env <name>` | Select the environment overlay (`[env.<name>]` in `.kit.toml`). Also honored as `KIT_ENV`. |
| `--version` / `-v`              | Print kit version + exit.                                                                  |
| `--help` / `-h`                 | Print top-level help + exit.                                                               |

`--read-only`, `--readonly`, `--non-interactive` and `--env=<name>` may be
written before or after the command word. `kit --read-only check` and
`kit check --read-only` are equivalent. Every command accepts them; a command
that rejects unknown flags allows these on top of its own.
Both environment flag forms are valid before or after the command word.
Missing, empty, and repeated environment selections produce exit 2 before command effects.
Use `--help`, `--version`, and `--non-interactive` without a value.
Inline values such as `--help=false` produce exit 2 before command effects.
The bare help and version flags retain their documented precedence.

`--version` and `--help` / `-h` are answered before dispatch when they precede `--`, so
the command itself never runs: `--version` after any command prints kit's version
and does nothing else, and `--help` after a command prints that command's help.
`-v` is honored as the first word (`kit -v`).
Help takes precedence when both bare help and version flags appear.
Both responses precede policy activation and argument validation. Neither response writes a policy audit event.

`KIT_READ_ONLY` also accepts `true`, `yes`, and `on`, ignoring case and surrounding spaces.
Read commands can still initialize local machine state under `~/.kit`, including memory
database and device identity files. Read-only mode does not guarantee a write-free home directory.
Initial activation can append a local audit event. It does not grant the command permission to write.

**`[tools]` pins say what they check.** An exact pin (`bun = "1.3.10"`) is a prefix match on
the installed version. `latest` now means _current_: kit resolves the newest version the tool's
own installer would give and reports drift — `!` with `53.1.1 → 59.1.4 available` in the tools
table — instead of passing because the binary answered `--version`, which is how
`✓ vercel 53.1.1 (need latest)` stood for six majors. When the newest version cannot be
determined (air-gap, an installer with no registry kit can query, a lookup that timed out) the
row is `−  currency unchecked: <reason>` — never a pass. A pin of `any`, `present` or `*`
asserts presence only, and says so.

## Command flags

**Flags absent from the dispatch table are rejected.** Every command uses `src/flag-surface.ts`.
An unsupported flag produces exit 1 and a list of accepted flags.
Explicit declarations in `contracts/command-flags.json` define each reviewed command's own flags.
Each declaration includes a reason and references to behavioral tests.
Commands without declarations still use a source scan. That scan can include unrelated flags from imported code.
The generated list and its drift test do not prove that every accepted flag affects behavior.
The full command behavior audit remains open.

The explicit declarations also identify flags that accept no value.
For example, use `kit whoami --json`, not an inline value such as `--json=true`.
The declared `--json` flags on `whoami` and `ingest`, and `create-plugin --skip-install`, reject inline values with exit 2.
The rejection occurs before policy activation or command effects. Undeclared value rules remain unverified.

For `kit run`, arguments after `--` pass to the child unchanged, such as `kit run -- pnpm test --watch`.
For `guard-observe`, the tool name starts the child argument boundary. An explicit `--` is optional.
In read-only mode, observations continue, but Kit does not refresh shims or provision triage tools.
An install observation records an explicit reason when read-only mode prevents triage.

## Preview flags

Use the bare `--dry-run` flag with `heal`, `config migrate`, `pr-worker install` ([the pull request worker](PR_WORKER.md)), or `escalate feed`.
The secret operations `sync`, `migrate`, `vault-migrate`, and `rotate` also support it.
Other command forms reject this flag with exit 2 before command dispatch.
Values such as `--dry-run=true` also produce exit 2. They never silently disable preview mode.
Arguments after `kit run --` belong to the child tool.
For `guard-observe`, arguments from the tool name onward belong to the observed tool.
An optional `--` can separate Kit options from that tool name.
