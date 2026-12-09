# kit-health

A Claude Code mod that keeps kit's status above the prompt. It shows the setup score and the next
step, the open actions kit tracks for the project, the tools that are not logged in, the result
of kit's security gate, how far behind kit's services and runtimes are (`kit upstream check`), and
the findings of the container image scan (`kit scan`). After a turn that edited files it runs the
security check again.

It is a thin client. It decides nothing and imports nothing from kit. Every fact comes from a kit
command: `kit statusline --json`, `kit memory pal list --json`, `kit tools list --auth --json` and
`kit check`, `kit upstream check --json` and `kit scan --json`. Every string from kit is stripped of
escape sequences and control characters before it is drawn, so a hostile file name or report text
cannot move the cursor or forge a row. On a kit that has no `--json` for the status line it reads the text form instead, and a
missing kit is shown as an error, never as an empty status.

## Use

The mod ships in kit's npm package, at kit's own version. Install kit, then the mod, then restart
Claude Code:

```bash
npm i -g sandstream-kit
kit mod install
```

`kit mod install` adds the `plugins/` folder of the installed kit as the marketplace `kit` and
installs `kit-health@kit`. It removes `kit-health@kit-health`, the copy from the mod's old
repository, when that is installed. `kit upgrade --self` runs `kit mod update`, so a new kit brings
its mod. `kit mod` shows what is installed.

To try it from a checkout, add it to one session instead:

```bash
claude --plugin-dir /path/to/kit/plugins/kit-health
```

The header lists what needs attention most urgent first: failures, then things to look at, then what
is fine. Plain information (no `.kit.toml` here, a kit too old for an upstream check, no image to
scan) sits behind one small `ⓘ` button. The chips wrap as whole chips on a narrow terminal.

The panel folds out in five parts, each with its own button: the actions, the security gate, the
upstream lines, the image findings, and the gaps (what setup still lacks, and the tools that are
logged out). Only one part is open at a time: opening one closes the other. The security chip shows no age (the fold-out has it), so `Check` stays on the same row. The actions part closes by itself when the list is empty. `Scan images` runs
`kit scan` on demand. The upstream and image rows appear only when the installed kit lists them: the mod asks
`kit statusline --json` for `features` and offers nothing that is not listed. On a kit that does
not list them, the `Scan images` button and the upstream row are hidden, and one note behind the
`ⓘ` button says the kit has no `kit upstream`.

## Login gaps

The vault comes first: kit says which secrets store the project chose (`[secrets].store`) and the CLI
behind it. With no store the gap says `no vault chosen`; a logged-out vault tool reads
`infisical (vault): not logged in`. Without a `.kit.toml`, or on a kit that does not report a vault,
there is no vault gap.

Other tools: a tool is a login gap only when the project uses it: it is under `[tools]`, or the project declares
its login under `[services]`. A tool that kit merely found on the machine and probes with its own
default check (for example `op` on a project whose vault is Infisical) is not shown as logged out.

## Run buttons

A line that recommends a command gets a `Run: <command>` button: a security row such as
`... -run: osv-scanner -r .`, an open action, and a setup gap that names a kit command. The button
shows the whole command, and what the command said (first line and exit code) stays under the header
until you press `×`.

The text of a recommendation comes from kit and from stored memory, so it is never trusted. The
mod offers a button only when the text equals one command of a fixed list, character for character
(ASCII, single spaces): `kit init`, `kit setup`, `kit fix`, `kit install`, `kit doctor`,
`kit check [--category <name>]`, `kit hooks add [<name>]`, `kit upstream check` and
`osv-scanner -r .`. A program with other arguments, another subcommand (such as one that rotates or
purges secrets), a path, a look-alike or invisible character, or shell syntax gets the text and no
button. The label is built from the matched command, so the person sees what runs, and nothing
runs without a press.

## Develop

```bash
claude plugin validate .   # manifest, hooks and the engine's own checks
claude plugin test .       # the tests in tests/
KIT_BIN=/path/to/kit/dist/cli.js node scripts/refresh-fixtures.mjs   # real kit output into tests/fixtures.ts
```

`tests/contract.test.ts` checks that the mod reads what kit really prints. It runs against
`tests/fixtures.ts`, which `scripts/refresh-fixtures.mjs` writes from a live kit. Refresh the fixtures
after a kit release. A changed kit output then fails the contract test and not a user's session.

The Claude Code typings in `.claude-plugin/types/` are written by the engine when the mod loads and
are not committed.

## Status

The gap button shows the setup score (`⚠ 1 gap · 5/6`), so the kit status line under the prompt is not needed when this mod is loaded. Turn it off by removing `statusLine` from your Claude Code settings. `kit statusline` stays: the mod reads its `--json`, and other agents show it.

An action list too long to read does not hide the band: the actions button then counts from `kit statusline --json` and points to `kit memory pal list`.

The mod has kit's version (`src/bundled-mod.test.ts` fails when they differ). 89 tests pass: the parsers, the sanitising of every string from kit, the five
fold-out buttons on the terminal and desktop surfaces, and the contract against kit's `--json`.

## License

MIT, as kit.
