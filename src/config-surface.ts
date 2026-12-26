/**
 * kit's declared CONFIGURATION SURFACE — every `.kit.toml` section, what it is for, and what
 * declaring it buys.
 *
 * WHY THIS EXISTS. `.kit.toml` has 23 sections. Six of the most-used ones — `[tools]`, `[services]`,
 * `[secrets]`, `[skills]`, `[governance]`, `[hooks]` — carried no description anywhere in the type,
 * two (`[mcp]`, `[supply_chain]`) appeared in no document at all, and the rest were explained in
 * passing across thirty-odd files. `kit config knobs` listed 30 knobs covering four sections. So
 * "what can I configure, and where do I change it?" had no answer surface — not in the docs, not
 * from the CLI. This table is that answer, and `kit config sections` prints it.
 *
 * WHY A TABLE AND NOT PROSE IN A DOC: a hand-written reference rots silently. The test beside this
 * file scans `kitConfig` in `src/config.ts` and fails in BOTH directions — a section in the type
 * that is missing here, and an entry here that is not a real section. Unlike the flag surface,
 * over-documenting is also an error: a section that no longer exists sends the reader looking for
 * something kit will ignore.
 *
 * `docs/CONFIGURATION.md` is generated from this table, so the doc cannot drift from the code
 * either. Deterministic, not static.
 *
 * Each entry answers three questions and nothing else: what the section IS, what declaring it
 * BUYS (the reason to bother), and the smallest EXAMPLE that does something real.
 */

export interface ConfigSection {
  /** One line: what this section configures. */
  purpose: string;
  /** What declaring it buys — the operator's reason to care, not a restatement of the name. */
  buys: string;
  /** The smallest snippet that does something real. */
  example: string;
  /** Fuller treatment, when a document covers it. */
  docs?: string;
  /** The command that sets it up or inspects it, when one exists. */
  command?: string;
}

export const CONFIG_SECTIONS: Record<string, ConfigSection> = {
  version: {
    purpose: "Schema version of this file, as a top-level integer.",
    buys: "The config contract is frozen: kit can migrate an older file forward instead of guessing what an unknown shape meant.",
    example: "version = 1",
    command: "kit config migrate",
  },
  tools: {
    purpose: "Tool versions this project requires, provisioned through mise.",
    buys: "Everyone — and CI — runs the same versions, and `kit check` reports a drifted toolchain as a red row instead of a mystery failure.",
    example: '[tools]\nnode = "22"\npython = "3.12"',
    command: "kit install",
  },
  services: {
    purpose:
      "External CLIs this project authenticates against, with the login and check command for each.",
    buys: '"Am I logged in to the right things?" becomes one command rather than a per-tool guess.',
    example: '[services.github]\nlogin = "gh auth login"\ncheck = "gh auth status"',
    command: "kit login",
  },
  setup: {
    purpose: "Project bootstrap commands — install dependencies, migrate, verify.",
    buys: "A fresh clone reaches a working state from one command, in the order the project actually needs.",
    example: '[setup]\ninstall = "npm ci"\nverify = "npm test"',
    command: "kit bootstrap",
  },
  secrets: {
    purpose: "Which vault backs this project's secrets, and the key names it needs.",
    buys: "Keys are declared by NAME and resolved from a vault, so a plaintext value never has to exist in the repo — and a missing key is a check failure, not a runtime surprise.",
    example:
      '[secrets]\nstore = "1password"\n\n[secrets.keys]\nSTRIPE_SECRET_KEY = { source = "1password" }',
    docs: "docs/ENV_FUELING.md",
    command: "kit secrets",
  },
  skills: {
    purpose: "Agent skills this project requires or offers, and the registry to fetch them from.",
    buys: "Every agent working in the repo gets the same skills, pinned, instead of whatever each developer happens to have installed.",
    example: '[skills]\nrequired = { triage = "^1" }',
    docs: "docs/SKILLS_ARCHITECTURE.md",
    command: "kit skills",
  },
  governance: {
    purpose:
      "Whether agent operations are audited, under which environment, and the access/approval rules around them.",
    buys: "Agent actions produce a hash-chained evidence trail, and destructive ones can require approval — the difference between trusting an agent and being able to show what it did. `[governance.agent] max_ready_prs` (default 8) is how many finished pull requests (not a draft, no conflict, every check green, neutral or skipped) may wait for a person before `kit check` warns. The row refuses nothing, reads GitHub with the login of the merge-rule row (at most the oldest 30), and says `could not read` when it cannot look.",
    example:
      '[governance]\nenabled = true\nenvironment = "dev"\n\n[governance.agent]\nmax_ready_prs = 8',
    docs: "docs/ENFORCEMENT_AND_AUDIT.md",
    command: "kit governance",
  },
  hooks: {
    purpose: "Git hooks kit installs, and the commands each one runs.",
    buys: "The floor runs before a commit or push instead of after review — a staged credential is refused while it is still local.",
    example: '[hooks]\npre-commit = ["kit security scan-staged"]',
    command: "kit hooks add secret-scan",
  },
  deploy: {
    purpose: "Required platform env-var NAMES per project and environment.",
    buys: "`kit check --category deploy` diffs the names your platform has against the names this repo needs, and on Vercel fails a readable-secret, a secret shared by production and preview (`shared_ok` lists accepted ones) and a variable no code reads (`implicit_env` lists library-read ones), without reading a single value. A table `[deploy.health.<env>]` with a `url` names an endpoint that returns the running commit as JSON (`version_field` is an optional dot path, default `version`). `kit check --category deploy --online` reads it, and `kit check --category security --online` then marks each dependency finding as in the deployed lockfile or on the branch only (npm package-lock.json, not yet with `[projects]`). The read is opt-in, sends no request in air-gap mode, follows no redirect, and refuses private, link-local, metadata and loopback addresses.",
    example:
      '[deploy.vercel.environments.production]\nproject = "my-app"\nrequired = ["DATABASE_URL", "STRIPE_SECRET_KEY"]\n\n[deploy.health.production]\nurl = "https://www.example.com/api/version"',
    command: "kit check --category deploy",
  },
  browser: {
    purpose: "Browser-verification capability declaration.",
    buys: "kit can diagnose the local browser automation setup instead of a UI check failing for an unrelated reason.",
    example: "[browser]\nenabled = true",
    command: "kit browser",
  },
  agent: {
    purpose:
      "Who owns this repo's agent workflow: the person or team who answers for what its agents do.",
    buys: "`kit check` names the owner (row `agent workflow owner`) instead of warning that no one answers for `.claude/`, `.codex/`, `AGENTS.md` or `.github/hooks/`. CODEOWNERS covering those files satisfies the row too.",
    example: '[agent]\nowner = "@acme/platform"',
    command: "kit check",
  },
  workflow: {
    purpose:
      "The hooks this project's own workflow (AI-DLC, BMad, your own) depends on, by name. kit does not run or judge the workflow.",
    buys: "`kit check` fails (row `workflow guard hooks`) when one is no longer registered in the project's agent settings, so a guard cannot disappear unnoticed. `harnesses` names the agents that must each run them all.",
    example:
      '[workflow]\nname = "ai-dlc"\nhooks = ["guard-tool-call", "record-human-turn"]\nharnesses = ["Claude Code"]',
    command: "kit check",
  },
  agent_config: {
    purpose:
      "How `kit agent-config` generates the rules files agents read (CLAUDE.md, AGENTS.md, …).",
    buys: "Every harness gets the same project rules from one source, so a rule added once reaches Claude Code, Codex and Cursor alike.",
    example: "[agent_config]\nuser_rules = { include = true }",
    command: "kit agent-config",
  },
  context: {
    purpose: "The account and project each CLI must be pointed at, per tool.",
    buys: "A tool answering as the wrong org becomes a red row instead of a filtered result set that looks complete — and a pre-push hook can block the wrong-project push outright.",
    example:
      '[context.gcloud]\naccount = "me@example.com"\nproject = ["acme-dev", "acme-prod"]\n\n[context.terraform]\nbucket = "acme-state-dev"\nworkspace = "dev"',
    command: "kit context check",
  },
  projects: {
    purpose: "The project directories of a repository that holds several projects.",
    buys: "Kit checks the repo once in the root. It checks each declared project and any root manifest or infrastructure outside those projects. It warns when a project lacks scan inputs or has an unlisted child manifest. The next root run closes old unnamed findings when named project findings replace them. A direct run inside one project tracks its own findings. Kit scan runs a scanner that does not recurse (Snyk) once in each project, as snyk:<path>.",
    example: '[projects]\npaths = ["backend", "frontend", "infra/prod", "docker"]',
    command: "kit check",
  },
  licenses: {
    purpose:
      "Copyleft packages this repo accepts in the license check, each with the exact license and a reason.",
    buys: "A reviewed decision, such as a dynamically linked LGPL binary, stops the license check from warning on every run, and the reason stays next to it. A key is a package name or a prefix ending in *. The entry applies only when the package reports exactly that license. An entry without a license or a reason is ignored and keeps the check at warn. Accepted packages are still listed in the check detail.",
    example:
      '[licenses.allow]\n"@img/sharp-libvips-*" = { license = "LGPL-3.0-or-later", reason = "dynamically linked optional binary of sharp" }',
    command: "kit check --category security",
  },
  anon_access: {
    purpose: "Database tables that the public anon role may read on purpose, each with a reason.",
    buys: "A table that a public page needs, such as a list of markets or active products, stops the anonymous database access check from warning on every run, and the reason stays next to it. A declaration applies only to a table without a personal-looking column; a table with one still fails. An entry with an empty reason is ignored and keeps the check at warn. Declared tables are listed in the check detail.",
    example:
      '[anon_access.public]\nmarkets = "country list for the public order page"\nproducts = "active products shown in the kiosk"',
    command: "kit check --category security",
  },
  supply_chain: {
    purpose:
      "Install-time triage settings: which package scopes count as internal, and the cooling period for new releases.",
    buys: "A first-party scope is not triaged as an unknown third-party package, so the gate stops crying wolf on your own code. A release younger than min_release_age_days (default 14, 0 turns it off) is held back: kit triage and the install gate refuse it, and so do they a release whose age cannot be established. A security patch does not wait: the hold is waived when OSV, or for npm the npm advisory DB that npm audit reads, says the release is the first one that fixes an advisory for a version in your lockfile. The waived line names the source. min_release_age_enforce defaults to true; set it to false (or KIT_COOLING_ENFORCE=0 for one run) and a release inside the cooling period only gets a warning.",
    example:
      '[supply_chain]\ninternal_scopes = ["@acme"]\nmin_release_age_days = 14\nmin_release_age_enforce = true',
    command: "kit supply-chain",
  },
  scan: {
    purpose:
      "Scanner settings: which delegates run, the GuardDog toggle, a vault project for scanner tokens, container images to scan (images, images_from_dockerfiles), reviewed exceptions for the staged-secret scan ([[scan.allow]]), the client-exposed env allowlist, strict_pins, exploit_intel (CISA KEV, ENISA EU KEV and FIRST EPSS marks on kit scan findings), and advisories (opt in: `kit check` asks OSV for advisories per direct dependency and sends package names and versions to api.osv.dev).",
    buys: "The scan set is declared instead of improvised, and a deliberately allowed exception carries its reason next to it. For Maven, kit scan reads a generated target/bom.json with osv-scanner and grype. Generate it with mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom. Kit does not run Maven automatically. An entry in [[scan.allow]] silences one finding label in one file for kit security scan-staged. Kit reads it from the staged or committed .kit.toml, never the working copy, so review sees it. It needs a reason, a directory or a pattern is refused, the output names the entry that applied, and an entry that matches nothing is reported as stale. The pinned-versions check treats package.json ranges as pinned when a committed npm lockfile matches package.json, and requirements.txt ranges as pinned when one committed Python lock (requirements*.lock, pip-compile or uv pip compile output in requirements*.txt, uv.lock, poetry.lock, pdm.lock or Pipfile.lock) pins every one of them to an exact version inside its range; strict_pins = true turns that off and warns on every range.",
    example:
      '[scan]\nguarddog = true\ndelegates = ["osv-scanner", "trivy"]\nimages = ["ghcr.io/acme/api:1.4.2"]\n\n[[scan.allow]]\npath = ".gitlab-ci.yml"\nmatch = "keyed-secret"\nreason = "CI cache key, not a cryptographic key"\nreviewed = "2026-11-01"',
    command: "kit scan --list-delegates",
  },
  air_gap: {
    purpose:
      "No-egress posture: mirrors, offline threat data, and offline provenance verification.",
    buys: "The enclave's configuration is checked in and reproducible rather than living in one operator's shell environment.",
    example: '[air_gap]\nenabled = true\nnpm_registry = "https://npm.internal"',
    docs: "docs/AIR_GAP.md",
  },
  web: {
    purpose: "Web-search provider used by the features that need one.",
    buys: "Search runs through a provider you chose and can point at your own instance, rather than an implicit default.",
    example: '[web.search]\nprovider = "brave"',
    docs: "docs/PERFORMANCE_AND_DIAGNOSTICS.md",
  },
  env: {
    purpose: "Per-environment overrides of any section above.",
    buys: "Staging and production differ in the file instead of in someone's memory.",
    example: '[env.production.secrets]\nstore = "1password"',
  },
  mcp: {
    purpose: "Declared MCP-server connections for this project.",
    buys: "The servers an agent may reach are declared and reviewable, instead of whatever each developer has wired locally.",
    example:
      '[mcp.servers.github]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-github"]',
    docs: "docs/MCP_TOOLS_GUIDE.md",
  },
  policy: {
    purpose:
      "Which vendor writes an agent may perform, pre-approved by operation, and whether the install gate refuses the untriaged scripts it names.",
    buys: "An agent's write is checked against a declared list at kit's choke points — and an empty list is a lock, not a wildcard. untriaged_scripts = \"deny\" turns the gate's note on a bare install that runs lifecycle scripts into a refusal.",
    example: '[policy]\nuntriaged_scripts = "deny"\n\n[policy.agent_writes]\nvercel = ["env:add"]',
    docs: "docs/POLICY.md",
    command: "kit governance",
  },
  memory: {
    purpose: "Memory capture and PAL behaviour, including this project's sensitivity class.",
    buys: "What was decided survives the session, in a local store you own, classified so a restricted project is not indexed like a public one.",
    example: '[memory]\ndefault_class = "internal"\ntrack_findings = true',
    docs: "docs/MEMORY.md",
    command: "kit memory",
  },
  decisions: {
    purpose:
      "Whether a run must leave a decision ledger — the choices it made where the spec was silent.",
    buys: "The review surface that survives when nobody reads the diff: kit requires the artifact and verifies its shape, and fails a governed run that recorded nothing.",
    example: "[decisions]\nrequire = true",
    command: "kit decisions",
  },
  review: {
    purpose:
      "Opt-in thresholds for `kit scope` (growth over the branch's first commit, files outside its file set, the test share of lines added) and for `kit review gate` (`max_behind`: how many commits a pull request may be behind the default branch).",
    buys: "A branch that grows past the numbers a person set fails `kit scope` and asks that person to look, instead of growing round after round unnoticed. With `max_behind`, `kit review gate` and kit's reviewer App, reading it from the default branch's .kit.toml, hold a pull request more than that many commits behind main, and one behind at all while main's required CI is still running; a value that is not a whole number of 0 or more makes the gate incomplete. Unset, both only report. `kit hooks add scope-budget` (pre-push) and the `kit scope --budget` step in kit's CI templates run `kit scope`; both pass with one line until a threshold is set.",
    example: "[review]\nmax_growth = 2.0\nmax_new_files = 10\nmax_test_share = 0.5\nmax_behind = 5",
    command: "kit scope",
  },
  tests: {
    purpose:
      "Opt-in rows of `kit check`'s tests dimension: `require_smoke` adds `smoke test present`, which looks for a spec tagged `@smoke` under `e2e/`, `tests/e2e/` or `smoke/`.",
    buys: "A project that says it has an end-to-end smoke test gets a row that warns when none is left, and fails under `--enforce-tests`. kit only reads the files; it runs no test runner. Unset, the row does not appear.",
    example: "[tests]\nrequire_smoke = true",
    command: "kit check --category tests",
  },
  upstream: {
    purpose:
      "Adds or overrides the release sources kit upstream watches: npm packages and GitHub repos per service, or disables a built-in one.",
    buys: "A service kit does not know yet, or a fork with its own release feed, is watched without a code change.",
    example: '[upstream.acme]\nnpm = ["acme-sdk"]\ngithub = ["acme/acme-js"]',
    command: "kit upstream check",
  },
  update: {
    purpose: "Whether kit surfaces a newer published version, and whether it may self-update.",
    buys: "A pinned fleet stays pinned, and an operator who wants the banner keeps it — the choice is in the repo rather than in each shell.",
    example: "[update]\ncheck = true",
    command: "kit upgrade --self",
  },
  coverage: {
    purpose: "Which standards the evidence map scores against.",
    buys: "The coverage report covers the standards you are actually asked about, rather than all eight.",
    example: '[coverage]\nstandards = ["asvs", "ssdf"]',
    docs: "docs/STANDARDS.md",
    command: "kit coverage --list-standards",
  },
  standards: {
    purpose: "The deterministic dev-standards gate, and whether it fails on net-new findings.",
    buys: "Code standards are enforced by a gate with a baseline instead of by review memory.",
    example: "[standards]\nenforce = true",
    docs: "docs/STANDARDS.md",
    command: "kit standards",
  },
};

/** Section names kit accepts, sorted — the denominator for "what can I configure?". */
export function configSectionNames(): string[] {
  return Object.keys(CONFIG_SECTIONS).sort();
}
