# Configuration

**GENERATED** from `src/config-surface.ts` — run `node scripts/gen-config-doc.mjs` after adding a
section. `config-surface.test.ts` fails when a section exists in `kitConfig` and not in that table,
and when the table describes a section kit no longer has, so this reference cannot drift from the
code in either direction.

Everything below lives in `.kit.toml` at the project root. `kit config sections` prints the same
list in the terminal, marking which ones this repo already declares.

kit accepts **32 sections**.

| Section | What it configures | Set up with |
| --- | --- | --- |
| [`[agent]`](#agent) | Who owns this repo's agent workflow: the person or team who answers for what its agents do. | `kit check` |
| [`[agent_config]`](#agent_config) | How `kit agent-config` generates the rules files agents read (CLAUDE.md, AGENTS.md, …). | `kit agent-config` |
| [`[air_gap]`](#air_gap) | No-egress posture: mirrors, offline threat data, and offline provenance verification. | [docs](AIR_GAP.md) |
| [`[anon_access]`](#anon_access) | Database tables that the public anon role may read on purpose, each with a reason. | `kit check --category security` |
| [`[browser]`](#browser) | Browser-verification capability declaration. | `kit browser` |
| [`[context]`](#context) | The account and project each CLI must be pointed at, per tool. | `kit context check` |
| [`[coverage]`](#coverage) | Which standards the evidence map scores against. | `kit coverage --list-standards` |
| [`[decisions]`](#decisions) | Whether a run must leave a decision ledger — the choices it made where the spec was silent. | `kit decisions` |
| [`[deploy]`](#deploy) | Required platform env-var NAMES per project and environment. | `kit check --category deploy` |
| [`[env]`](#env) | Per-environment overrides of any section above. | — |
| [`[governance]`](#governance) | Whether agent operations are audited, under which environment, and the access/approval rules around them. | `kit governance` |
| [`[hooks]`](#hooks) | Git hooks kit installs, and the commands each one runs. | `kit hooks add secret-scan` |
| [`[licenses]`](#licenses) | Copyleft packages this repo accepts in the license check, each with the exact license and a reason. | `kit check --category security` |
| [`[mcp]`](#mcp) | Declared MCP-server connections for this project. | [docs](MCP_TOOLS_GUIDE.md) |
| [`[memory]`](#memory) | Memory capture and PAL behaviour, including this project's sensitivity class. | `kit memory` |
| [`[policy]`](#policy) | Which vendor writes an agent may perform, pre-approved by operation, and whether the install gate refuses the untriaged scripts it names. | `kit governance` |
| [`[projects]`](#projects) | The project directories of a repository that holds several projects. | `kit check` |
| [`[review]`](#review) | Opt-in thresholds for `kit scope` (growth over the branch's first commit, files outside its file set, the test share of lines added) and for `kit review gate` (`max_behind`: how many commits a pull request may be behind the default branch). | `kit scope` |
| [`[scan]`](#scan) | Scanner settings: which delegates run, the GuardDog toggle, a vault project for scanner tokens, container images to scan (images, images_from_dockerfiles), reviewed exceptions for the staged-secret scan ([[scan.allow]]), the client-exposed env allowlist, strict_pins, exploit_intel (CISA KEV, ENISA EU KEV and FIRST EPSS marks on kit scan findings), and advisories (opt in: `kit check` asks OSV for advisories per direct dependency and sends package names and versions to api.osv.dev). | `kit scan --list-delegates` |
| [`[secrets]`](#secrets) | Which vault backs this project's secrets, and the key names it needs. | `kit secrets` |
| [`[services]`](#services) | External CLIs this project authenticates against, with the login and check command for each. | `kit login` |
| [`[setup]`](#setup) | Project bootstrap commands — install dependencies, migrate, verify. | `kit bootstrap` |
| [`[skills]`](#skills) | Agent skills this project requires or offers, and the registry to fetch them from. | `kit skills` |
| [`[standards]`](#standards) | The deterministic dev-standards gate, and whether it fails on net-new findings. | `kit standards` |
| [`[supply_chain]`](#supply_chain) | Install-time triage settings: which package scopes count as internal, and the cooling period for new releases. | `kit supply-chain` |
| [`[tests]`](#tests) | Opt-in rows of `kit check`'s tests dimension: `require_smoke` adds `smoke test present`, which looks for a spec tagged `@smoke` under `e2e/`, `tests/e2e/` or `smoke/`. | `kit check --category tests` |
| [`[tools]`](#tools) | Tool versions this project requires, provisioned through mise. | `kit install` |
| [`[update]`](#update) | Whether kit surfaces a newer published version, and whether it may self-update. | `kit upgrade --self` |
| [`[upstream]`](#upstream) | Adds or overrides the release sources kit upstream watches: npm packages and GitHub repos per service, or disables a built-in one. | `kit upstream check` |
| [`[version]`](#version) | Schema version of this file, as a top-level integer. | `kit config migrate` |
| [`[web]`](#web) | Web-search provider used by the features that need one. | [docs](PERFORMANCE_AND_DIAGNOSTICS.md) |
| [`[workflow]`](#workflow) | The hooks this project's own workflow (AI-DLC, BMad, your own) depends on, by name. kit does not run or judge the workflow. | `kit check` |

## agent

Who owns this repo's agent workflow: the person or team who answers for what its agents do.

**What it buys.** `kit check` names the owner (row `agent workflow owner`) instead of warning that no one answers for `.claude/`, `.codex/`, `AGENTS.md` or `.github/hooks/`. CODEOWNERS covering those files satisfies the row too.

```toml
[agent]
owner = "@acme/platform"
```

Set up with `kit check`.

## agent_config

How `kit agent-config` generates the rules files agents read (CLAUDE.md, AGENTS.md, …).

**What it buys.** Every harness gets the same project rules from one source, so a rule added once reaches Claude Code, Codex and Cursor alike.

```toml
[agent_config]
user_rules = { include = true }
```

Set up with `kit agent-config`.

## air_gap

No-egress posture: mirrors, offline threat data, and offline provenance verification.

**What it buys.** The enclave's configuration is checked in and reproducible rather than living in one operator's shell environment.

```toml
[air_gap]
enabled = true
npm_registry = "https://npm.internal"
```

Fuller treatment: [`docs/AIR_GAP.md`](AIR_GAP.md).

## anon_access

Database tables that the public anon role may read on purpose, each with a reason.

**What it buys.** A table that a public page needs, such as a list of markets or active products, stops the anonymous database access check from warning on every run, and the reason stays next to it. A declaration applies only to a table without a personal-looking column; a table with one still fails. An entry with an empty reason is ignored and keeps the check at warn. Declared tables are listed in the check detail.

```toml
[anon_access.public]
markets = "country list for the public order page"
products = "active products shown in the kiosk"
```

Set up with `kit check --category security`.

## browser

Browser-verification capability declaration.

**What it buys.** kit can diagnose the local browser automation setup instead of a UI check failing for an unrelated reason.

```toml
[browser]
enabled = true
```

Set up with `kit browser`.

## context

The account and project each CLI must be pointed at, per tool.

**What it buys.** A tool answering as the wrong org becomes a red row instead of a filtered result set that looks complete — and a pre-push hook can block the wrong-project push outright.

```toml
[context.gcloud]
account = "me@example.com"
project = ["acme-dev", "acme-prod"]

[context.terraform]
bucket = "acme-state-dev"
workspace = "dev"
```

Set up with `kit context check`.

## coverage

Which standards the evidence map scores against.

**What it buys.** The coverage report covers the standards you are actually asked about, rather than all eight.

```toml
[coverage]
standards = ["asvs", "ssdf"]
```

Set up with `kit coverage --list-standards`. Fuller treatment: [`docs/STANDARDS.md`](STANDARDS.md).

## decisions

Whether a run must leave a decision ledger — the choices it made where the spec was silent.

**What it buys.** The review surface that survives when nobody reads the diff: kit requires the artifact and verifies its shape, and fails a governed run that recorded nothing.

```toml
[decisions]
require = true
```

Set up with `kit decisions`.

## deploy

Required platform env-var NAMES per project and environment.

**What it buys.** `kit check --category deploy` diffs the names your platform has against the names this repo needs, and on Vercel fails a readable-secret, a secret shared by production and preview (`shared_ok` lists accepted ones) and a variable no code reads (`implicit_env` lists library-read ones), without reading a single value. A table `[deploy.health.<env>]` with a `url` names an endpoint that returns the running commit as JSON (`version_field` is an optional dot path, default `version`). `kit check --category deploy --online` reads it, and `kit check --category security --online` then marks each dependency finding as in the deployed lockfile or on the branch only (npm package-lock.json, not yet with `[projects]`). The read is opt-in, sends no request in air-gap mode, follows no redirect, and refuses private, link-local, metadata and loopback addresses.

```toml
[deploy.vercel.environments.production]
project = "my-app"
required = ["DATABASE_URL", "STRIPE_SECRET_KEY"]

[deploy.health.production]
url = "https://www.example.com/api/version"
```

Set up with `kit check --category deploy`.

## env

Per-environment overrides of any section above.

**What it buys.** Staging and production differ in the file instead of in someone's memory.

```toml
[env.production.secrets]
store = "1password"
```

## governance

Whether agent operations are audited, under which environment, and the access/approval rules around them.

**What it buys.** Agent actions produce a hash-chained evidence trail, and destructive ones can require approval — the difference between trusting an agent and being able to show what it did. `[governance.agent] max_ready_prs` (default 8) is how many finished pull requests (not a draft, no conflict, every check green, neutral or skipped) may wait for a person before `kit check` warns. The row refuses nothing, reads GitHub with the login of the merge-rule row (at most the oldest 30), and says `could not read` when it cannot look.

```toml
[governance]
enabled = true
environment = "dev"

[governance.agent]
max_ready_prs = 8
```

Set up with `kit governance`. Fuller treatment: [`docs/ENFORCEMENT_AND_AUDIT.md`](ENFORCEMENT_AND_AUDIT.md).

## hooks

Git hooks kit installs, and the commands each one runs.

**What it buys.** The floor runs before a commit or push instead of after review — a staged credential is refused while it is still local.

```toml
[hooks]
pre-commit = ["kit security scan-staged"]
```

Set up with `kit hooks add secret-scan`.

## licenses

Copyleft packages this repo accepts in the license check, each with the exact license and a reason.

**What it buys.** A reviewed decision, such as a dynamically linked LGPL binary, stops the license check from warning on every run, and the reason stays next to it. A key is a package name or a prefix ending in *. The entry applies only when the package reports exactly that license. An entry without a license or a reason is ignored and keeps the check at warn. Accepted packages are still listed in the check detail.

```toml
[licenses.allow]
"@img/sharp-libvips-*" = { license = "LGPL-3.0-or-later", reason = "dynamically linked optional binary of sharp" }
```

Set up with `kit check --category security`.

## mcp

Declared MCP-server connections for this project.

**What it buys.** The servers an agent may reach are declared and reviewable, instead of whatever each developer has wired locally.

```toml
[mcp.servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
```

Fuller treatment: [`docs/MCP_TOOLS_GUIDE.md`](MCP_TOOLS_GUIDE.md).

## memory

Memory capture and PAL behaviour, including this project's sensitivity class.

**What it buys.** What was decided survives the session, in a local store you own, classified so a restricted project is not indexed like a public one.

```toml
[memory]
default_class = "internal"
track_findings = true
```

Set up with `kit memory`. Fuller treatment: [`docs/MEMORY.md`](MEMORY.md).

## policy

Which vendor writes an agent may perform, pre-approved by operation, and whether the install gate refuses the untriaged scripts it names.

**What it buys.** An agent's write is checked against a declared list at kit's choke points — and an empty list is a lock, not a wildcard. untriaged_scripts = "deny" turns the gate's note on a bare install that runs lifecycle scripts into a refusal.

```toml
[policy]
untriaged_scripts = "deny"

[policy.agent_writes]
vercel = ["env:add"]
```

Set up with `kit governance`. Fuller treatment: [`docs/POLICY.md`](POLICY.md).

## projects

The project directories of a repository that holds several projects.

**What it buys.** Kit checks the repo once in the root. It checks each declared project and any root manifest or infrastructure outside those projects. It warns when a project lacks scan inputs or has an unlisted child manifest. The next root run closes old unnamed findings when named project findings replace them. A direct run inside one project tracks its own findings. Kit scan runs a scanner that does not recurse (Snyk) once in each project, as snyk:<path>.

```toml
[projects]
paths = ["backend", "frontend", "infra/prod", "docker"]
```

Set up with `kit check`.

## review

Opt-in thresholds for `kit scope` (growth over the branch's first commit, files outside its file set, the test share of lines added) and for `kit review gate` (`max_behind`: how many commits a pull request may be behind the default branch).

**What it buys.** A branch that grows past the numbers a person set fails `kit scope` and asks that person to look, instead of growing round after round unnoticed. With `max_behind`, `kit review gate` and kit's reviewer App, reading it from the default branch's .kit.toml, hold a pull request more than that many commits behind main, and one behind at all while main's required CI is still running; a value that is not a whole number of 0 or more makes the gate incomplete. Unset, both only report. `kit hooks add scope-budget` (pre-push) and the `kit scope --budget` step in kit's CI templates run `kit scope`; both pass with one line until a threshold is set.

```toml
[review]
max_growth = 2.0
max_new_files = 10
max_test_share = 0.5
max_behind = 5
```

Set up with `kit scope`.

## scan

Scanner settings: which delegates run, the GuardDog toggle, a vault project for scanner tokens, container images to scan (images, images_from_dockerfiles), reviewed exceptions for the staged-secret scan ([[scan.allow]]), the client-exposed env allowlist, strict_pins, exploit_intel (CISA KEV, ENISA EU KEV and FIRST EPSS marks on kit scan findings), and advisories (opt in: `kit check` asks OSV for advisories per direct dependency and sends package names and versions to api.osv.dev).

**What it buys.** The scan set is declared instead of improvised, and a deliberately allowed exception carries its reason next to it. For Maven, kit scan reads a generated target/bom.json with osv-scanner and grype. Generate it with mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom. Kit does not run Maven automatically. An entry in [[scan.allow]] silences one finding label in one file for kit security scan-staged. Kit reads it from the staged or committed .kit.toml, never the working copy, so review sees it. It needs a reason, a directory or a pattern is refused, the output names the entry that applied, and an entry that matches nothing is reported as stale. The pinned-versions check treats package.json ranges as pinned when a committed npm lockfile matches package.json, and requirements.txt ranges as pinned when one committed Python lock (requirements*.lock, pip-compile or uv pip compile output in requirements*.txt, uv.lock, poetry.lock, pdm.lock or Pipfile.lock) pins every one of them to an exact version inside its range; strict_pins = true turns that off and warns on every range.

```toml
[scan]
guarddog = true
delegates = ["osv-scanner", "trivy"]
images = ["ghcr.io/acme/api:1.4.2"]

[[scan.allow]]
path = ".gitlab-ci.yml"
match = "keyed-secret"
reason = "CI cache key, not a cryptographic key"
reviewed = "2026-11-01"
```

Set up with `kit scan --list-delegates`.

## secrets

Which vault backs this project's secrets, and the key names it needs.

**What it buys.** Keys are declared by NAME and resolved from a vault, so a plaintext value never has to exist in the repo — and a missing key is a check failure, not a runtime surprise.

```toml
[secrets]
store = "1password"

[secrets.keys]
STRIPE_SECRET_KEY = { source = "1password" }
```

Set up with `kit secrets`. Fuller treatment: [`docs/ENV_FUELING.md`](ENV_FUELING.md).

## services

External CLIs this project authenticates against, with the login and check command for each.

**What it buys.** "Am I logged in to the right things?" becomes one command rather than a per-tool guess.

```toml
[services.github]
login = "gh auth login"
check = "gh auth status"
```

Set up with `kit login`.

## setup

Project bootstrap commands — install dependencies, migrate, verify.

**What it buys.** A fresh clone reaches a working state from one command, in the order the project actually needs.

```toml
[setup]
install = "npm ci"
verify = "npm test"
```

Set up with `kit bootstrap`.

## skills

Agent skills this project requires or offers, and the registry to fetch them from.

**What it buys.** Every agent working in the repo gets the same skills, pinned, instead of whatever each developer happens to have installed.

```toml
[skills]
required = { triage = "^1" }
```

Set up with `kit skills`. Fuller treatment: [`docs/SKILLS_ARCHITECTURE.md`](SKILLS_ARCHITECTURE.md).

## standards

The deterministic dev-standards gate, and whether it fails on net-new findings.

**What it buys.** Code standards are enforced by a gate with a baseline instead of by review memory.

```toml
[standards]
enforce = true
```

Set up with `kit standards`. Fuller treatment: [`docs/STANDARDS.md`](STANDARDS.md).

## supply_chain

Install-time triage settings: which package scopes count as internal, and the cooling period for new releases.

**What it buys.** A first-party scope is not triaged as an unknown third-party package, so the gate stops crying wolf on your own code. A release younger than min_release_age_days (default 14, 0 turns it off) is held back: kit triage and the install gate refuse it, and so do they a release whose age cannot be established. A security patch does not wait: the hold is waived when OSV, or for npm the npm advisory DB that npm audit reads, says the release is the first one that fixes an advisory for a version in your lockfile. The waived line names the source. min_release_age_enforce defaults to true; set it to false (or KIT_COOLING_ENFORCE=0 for one run) and a release inside the cooling period only gets a warning.

```toml
[supply_chain]
internal_scopes = ["@acme"]
min_release_age_days = 14
min_release_age_enforce = true
```

Set up with `kit supply-chain`.

## tests

Opt-in rows of `kit check`'s tests dimension: `require_smoke` adds `smoke test present`, which looks for a spec tagged `@smoke` under `e2e/`, `tests/e2e/` or `smoke/`.

**What it buys.** A project that says it has an end-to-end smoke test gets a row that warns when none is left, and fails under `--enforce-tests`. kit only reads the files; it runs no test runner. Unset, the row does not appear.

```toml
[tests]
require_smoke = true
```

Set up with `kit check --category tests`.

## tools

Tool versions this project requires, provisioned through mise.

**What it buys.** Everyone — and CI — runs the same versions, and `kit check` reports a drifted toolchain as a red row instead of a mystery failure.

```toml
[tools]
node = "22"
python = "3.12"
```

Set up with `kit install`.

## update

Whether kit surfaces a newer published version, and whether it may self-update.

**What it buys.** A pinned fleet stays pinned, and an operator who wants the banner keeps it — the choice is in the repo rather than in each shell.

```toml
[update]
check = true
```

Set up with `kit upgrade --self`.

## upstream

Adds or overrides the release sources kit upstream watches: npm packages and GitHub repos per service, or disables a built-in one.

**What it buys.** A service kit does not know yet, or a fork with its own release feed, is watched without a code change.

```toml
[upstream.acme]
npm = ["acme-sdk"]
github = ["acme/acme-js"]
```

Set up with `kit upstream check`.

## version

Schema version of this file, as a top-level integer.

**What it buys.** The config contract is frozen: kit can migrate an older file forward instead of guessing what an unknown shape meant.

```toml
version = 1
```

Set up with `kit config migrate`.

## web

Web-search provider used by the features that need one.

**What it buys.** Search runs through a provider you chose and can point at your own instance, rather than an implicit default.

```toml
[web.search]
provider = "brave"
```

Fuller treatment: [`docs/PERFORMANCE_AND_DIAGNOSTICS.md`](PERFORMANCE_AND_DIAGNOSTICS.md).

## workflow

The hooks this project's own workflow (AI-DLC, BMad, your own) depends on, by name. kit does not run or judge the workflow.

**What it buys.** `kit check` fails (row `workflow guard hooks`) when one is no longer registered in the project's agent settings, so a guard cannot disappear unnoticed. `harnesses` names the agents that must each run them all.

```toml
[workflow]
name = "ai-dlc"
hooks = ["guard-tool-call", "record-human-turn"]
harnesses = ["Claude Code"]
```

Set up with `kit check`.
