/**
 * Help for multi-word sub-commands (e.g. `kit memory search`). Help-only: no dispatch handler or
 * stability tier of their own; cli.ts merges these into COMMAND_HELP, which `kit <cmd> <sub> --help`,
 * `kit help <cmd>` and contracts/kit.opencli.json all read.
 *
 * Kept out of cli.ts so the table can cover every dispatched subcommand without growing the entry
 * point. src/subcommand-help.test.ts fails when a `kit <cmd> <sub>` row in docs/COMMANDS.md has no
 * entry here, which is how 46 of them had come to print only their parent's one-liner.
 */
export const SUBCOMMAND_HELP: Record<string, string> = {
  "escalate pr":
    "Read the current pull request, its signed review receipt and independent review reports, and write the exact actions to .kit-escalation.txt (--merge-denied after a permission layer refuses a merge)",
  "escalate feed":
    "Track what outside services report as broken as action items: github (failed workflows on the default branch, open Dependabot alerts) and vercel (failed production deploys). kit escalate feed <github|vercel> [--repo owner/name | --team id-or-slug] [--dry-run] [--json]",
  "insight commands":
    "Which kit commands each agent ran itself, from the memory index (kit memory index): per harness, the runs per command, and the commands its instruction file names that it never ran. Claude Code and Codex are read; another agent shows as unknown. Calls made by hooks are not counted. kit insight commands [--all] [--json]",
  "insight wait":
    "Agent time vs time waiting on you, from the memory index: per harness, the turns (a prompt you typed to the agent's last message before your next one), the agent's time and the time until your next prompt (share, median, p90). Subagent sessions are left out; waits include nights. kit insight wait [--json]",
  "review compare":
    "Group external reviews for HEAD by file, line and pattern. Use kit review compare [--json] < reports.jsonl. Reports are unverified. See docs/review-compare.md",
  "review gate":
    "Read-only, deterministic verdict on one pull request: kit review gate --pr <n> [--repo owner/name] [--json]. Prints approve (exit 0), owner (3: protected path, wide module or over 1500 lines), hold (4: failed checks or red main), pending (5) or incomplete (6: a read failed; never approves), with the reasons and the exact head SHA; appends one audit row. Reads GitHub, not the agent, so it is harness-neutral. Never posts. Token: GITHUB_TOKEN or GH_TOKEN, none for public repos",
  "review receipt-page":
    "Render one readable PR receipt page in Swedish or English highlighting what was NOT checked: kit review receipt-page [path] [--lang sv|en] [--format md|html] [--out <file>] [--key <pem|fp|file>]",
  "check verify-attestation": "Verify a signed .kit-check-attestation.json receipt",
  "gate-test issue":
    "Mint a one-time code and print the harmless `kit gate-test fire <code>` command to run inside your agent session [--ttl <sec>] [--json]",
  "gate-test fire":
    "Harmless gate-fire probe carrying a one-time code; gate-bash always refuses and records it. If this command executes, the gate did not fire (records did-not-fire and exits non-zero)",
  "gate-test verify":
    "Verify a recorded gate-bash refusal for an issued, unexpired, unused one-time code (consumes the code on success; never infers proof from configuration) [--json]",
  "gate-test status":
    "Show per-agent and per-program gate-fire proof overview with staleness (kit version, hook file, settings folder, 7-day age); never reports works without a recorded refusal [--json]",
  "proof publish":
    "Write a sanitized, Ed25519-signed bundle of this project's PR receipt and gate-fire proofs to a local company folder (--dir <folder> or KIT_PROOF_DIR); no secrets, no command text, no network [--receipt <path>] [--json]",
  "proof overview":
    "Read a local company proof folder offline and list computers, projects, last proof, receipt status (missing/stale/unverifiable/valid) and gaps (--dir <folder> or KIT_PROOF_DIR) [--key <pem|fp|file>] [--max-age-days <n>] [--json]",
  "check verify-vercel-token": "Verify an environment-provided Vercel token",
  "check compare":
    "Diff two `kit check --json` runs — what changed, with lost coverage ranked above a regression",
  "airgap verify":
    "Prove zero-egress: assert every scanner that would run air-gapped resolves to a local artifact (no cloud-only, no registry semgrep config)",
  "profile show": "Render the declared project profile with per-line reconciliation marks",
  "profile freeze":
    "Snapshot the discovered toolchain into .kit-profile.toml (preserves operator-authored workflows/plugins/scope/gates)",
  "profile check":
    "Report declared-vs-discovered drift (--gate fails CI on any drift; honest skip when no profile declared)",
  "profile sign":
    "Sign the profile (scope/RoE) into .kit-profile.sig via your identity/keystore — offline-verifiable",
  "profile verify":
    "Verify .kit-profile.sig offline (--key pin → local identity → org .kit-policy.signers)",
  "profile export":
    "Export a portable signed bundle (profile + signature + signer key) to --out or stdout",
  "profile import":
    "Import a portable bundle on a fresh host — integrity-verify offline, fail-closed on tamper/revoked (authoritative only once the signer is anchored)",
  "broker enforce-readiness":
    "Read the recorded observe window (.kit-audit.jsonl) and report whether it's safe to flip exec-broker to enforce: ready | would-block (+ exactly what breaks) | untested | unverifiable (audit evidence cannot be verified) (--gate fails CI on any not-ready verdict)",
  "broker enforce":
    "Enable broker enforcement and verify the signed profile. --force overrides readiness. When audit logging is enabled, the command records the request before it updates the profile.",
  "browser doctor":
    "Diagnose browser-verification readiness from [browser], selecting Playwright, system Chrome, CDP, or a blocker (--json)",
  "browser status": "Print the selected browser strategy and top-level verdict (--json)",
  "browser cdp-url":
    "Print the detected Chrome DevTools Protocol URL, if one is configured or reachable (--json)",
  "browser playwright-env":
    "Print shell exports for browser test runners (--json emits the same env object)",
  "memory index": "Index every supported agent transcript into the SQLite memory store",
  "memory search":
    "Full-text search memory (current project; --global for all; --fresh = recency-aware ranking; --exact = the text as written, every match counted)",
  "memory receipts":
    "Which sessions stored messages were shown to, and how many were left out (optional uuid; --json)",
  "memory stats": "Show what the local memory store contains",
  "memory project":
    "Show or initialize the checked-in project identity used for cross-clone recall",
  "memory suggest":
    "Emit a BYO-LLM review prompt (recent activity + open items) — pipe to your own model",
  "memory merge": "Merge another machine's memory.db into this one (dedup by uuid)",
  "memory sync":
    "Import a memory export or encrypted backup (task descendants advance, concurrent alternatives retained; file_index excluded)",
  "memory install":
    "Wire Claude Code prompt/start/end hooks and silent Codex start/end hooks into lifecycle config",
  "memory scan":
    "Scan the memory store for stored secrets, or prompt-injection patterns with --injection (exit 1 on a high-confidence finding)",
  "memory backup": "Encrypted backup of the memory store (AES-256-GCM; KIT_MEMORY_PASSPHRASE)",
  "memory restore": "Restore an encrypted memory backup (e.g. on a new machine)",
  "memory share": "Promote a curated, secret-scanned entry to the shared (team) memory",
  "memory areas": "List shared responsibility areas (stripe, whatsapp, …)",
  "memory area": "Show shared entries for one area (decisions, how-built, status, security)",
  "memory context":
    "Push-surface active decisions for the area(s) whose files you're touching (deterministic, path→cluster)",
  "memory pal":
    "Pending action ledger: open work and its handoff between sessions (claim/renew/release/takeover) — list/show/add/configure/claim/renew/takeover/release/reopen/done/snooze/resolve/forget/verify/import/prune",
  "memory pal claim":
    "Claim inspected work: kit memory pal claim <id> [label] --harness <name> --session <id> --expect <frontier>",
  "memory pal renew":
    "Renew owned work and receive a new frontier: kit memory pal renew <id> --harness <name> --session <id> --expect <frontier>",
  "memory pal takeover":
    "Explicitly take over claimed work: kit memory pal takeover <id> [label] --harness <name> --session <id> --expect <frontier> [--take <head>] (required for multiple heads)",
  "memory pal configure":
    "Configure a local verifier: kit memory pal configure <id> (--manual | --verify-file <path> | --verify-http <url> [--expect <code>])",
  "memory pal show":
    "Inspect causal task state without writes: kit memory pal show <id> [--history] [--json]",
  "memory pal resolve":
    "Resolve observed alternatives: kit memory pal resolve <id> --expect <frontier> (--take <revision> | --state <file>) [--harness <name> --session <id>] (contested claims require takeover)",
  "memory pal forget":
    "Erase a task and its history with a sync tombstone: kit memory pal forget <id> --expect <frontier> [--harness <name> --session <id>] [--json] (claimed work requires its owner)",
  "memory save": "Bookmark the current session as a named copilot",
  "memory threads": "List saved copilots (current project; --global for all)",
  "memory resume": "Print the resume command for a saved copilot (by name or number)",
  "login --plan":
    "Show the resolved auth strategy per service (vault/interactive/capture + passkey) without logging in",
  "secrets sync": "Push resolved secrets to GitHub Actions / .env.ci / stdout",
  "secrets migrate": "Migrate plaintext secrets in .env* → configured vault",
  "secrets set":
    "Capture a value to the vault: kit secrets set <KEY> --stdin (safer) | --value <v>",
  "secrets rotate": "Rotate a key: write new value to vault (explicit / random)",
  "secrets onecli": "Register a key with OneCLI gateway so agent never sees the real value",
  "secrets purge-history":
    "Destructive: rewrite git history to remove a leaked value (--force-history)",
  "secrets propagate":
    "Push a value to deploy targets only (skips vault-write). --stdin safer than --value",
  "secrets revoke-old": "Revoke a previously-minted scoped key (Supabase Mgmt API)",
  "env switch": "Switch active environment (dev/staging/prod). Gates prod-key reads.",
  "env current": "Show active environment marker",
  "security policy": "Dependency allowlist enforcement (init|add|check)",
  "security clear-cache": "Clear cached scanner binary (after intentional rebuild)",
  "security scan-staged": "Pre-commit: scan staged files for credential patterns",
  "security scan-build": "Scan build artifacts (.next/, dist/) for inlined secrets",
  "security scan-transcripts": "Scan agent transcripts + prompt caches for leaked credentials",
  "security scan-outbound":
    "Fail when outbound text (a PR body, commit message or release note; a file or - for stdin) repeats a private agent instruction file: untracked or ignored instruction files in the repo and the user-level ones of Claude Code (~/.claude) and Codex ($CODEX_HOME or ~/.codex). Character n-gram overlap, no model; text also in a tracked instruction file is not a leak. Prints the span, file and line, never the file. kit security scan-outbound <file|-> [--min-chars <n>, default 40] [--json]",
  "security routes":
    "Inventory, not a verdict: list Express, Fastify, Hono, Next.js and SvelteKit routes whose path has an id parameter or names admin, login, signup, register, reset, password, or a sign-in code (otp, 2fa, mfa, verify), or whose file imports an AI SDK, with the auth guard and rate limiter names seen. IDOR and rate limits are not decided statically; exits 0. kit security routes [--json]",
  "security costs": "Snapshot per-key spend vs policy cap (Stripe live; others stubbed)",
  "security check-gitignore": "Verify .gitignore covers sensitive paths (--fix to auto-patch)",
  "security verify-pull": "After git pull: audit new deps, gitignore drops, introduced secrets",
  "security prescan":
    "Multi-repo baseline sweep (secrets, gitignore, branch-protect; --deep adds CVE/workflow-drift/bumblebee; --format=json + --vs-baseline=<path> for CI drift)",
  "security prescan-diff":
    "Diff two prescan reports — surface new regressions + fixed findings since baseline",
  "audit secrets":
    "Forensics: who/what touched each key + when (reads audit log); --target <platform> lists the keys kit pushed there; --key <NAME> --since <ISO> answers whether NAME was read or written through kit since then, from a verified chain (exit 1 when it does not verify)",
  "audit verify":
    "Verify the audit chain and HMAC seal. --all --strict requires at least one verified log. --require-external also requires authenticated receipt and current checkpoint verification, including with --all.",
  "audit anchor":
    "Seal the audit log with the machine-local HMAC key. --external requires KIT_EXTERNAL_ANCHOR_CMD and KIT_EXTERNAL_ANCHOR_VERIFY_CMD before publication.",
  "audit export": "Emit the audit log for a SIEM (--format cef|syslog|json)",
  "audit session":
    "What kit's gates recorded for one session and each agent in it, to set beside the agent's own summary: refusals, pushes let through, hosts reached under a signed scope. [<session id>] [--json]; the newest session by default. It says when there is no record",
  "audit transcripts":
    "Experimental. Count agent tool calls in ~/.claude/projects transcripts that carried your git or Claude account identity, and which were network-shaped (--identity, --json, --fail-on-network); offline, never prints a value",
  "auth elevate":
    "Confirm project approval in a terminal (--scope <name>, --ttl-minutes <1..240>); --list-scopes [--json] lists scope definitions without approval",
  "auth status": "Show this project's local approval marker (--json for structured output)",
  "auth revoke": "Remove this project's approval marker; a failed removal returns an error",
  "auth setup-totp":
    "Enroll a TOTP secret (--issuer <name>, --account <name>, --overwrite); writes ~/.kit/totp-secret with owner-only access",
  "hooks add": "Install a built-in hook (secret-scan, post-pull-audit, context-check)",
  "hooks uninstall": "Remove the configured git hooks (enforcement off until re-installed)",
  "setup --recommended":
    "Opinionated profile: setup + memory hooks + git secret-scan/context-check gates",
  "context check":
    "Verify each CLI's live account+project matches .kit.toml [context] (exits non-zero on mismatch)",
  "context use": "Activate the declared context: gcloud config + repo git identity",
  "context --prompt": "Print a compact active-gcloud indicator for your shell prompt (PS1)",
  "config migrate":
    "Migrate .kit.toml to the current schema version (--dry-run inspect, --check CI gate, --force overwrite backup)",
  "config knobs": "List power-user env vars + .kit.toml fields kit honors (--json)",
  version: "Print kit version",
  completions: "Output shell completion script (bash, zsh, fish)",
  help: "Show this help",
  "config recommend":
    "The recommended posture as a report — what this repo would gain, writing nothing",
  "config sections":
    "Every .kit.toml section: what it configures, what declaring it buys, the smallest example, and which ones this repo already declares",
  "monkey-test plan":
    "Detect stack, package manager, Playwright, dev server, seed, local env source, money provider markers, Tauri or Electron desktop shells, harness files, and static security findings",
  "monkey-test init":
    "Create/update the managed Playwright monkey-test harness (playwright.monkey.config.ts, tests/monkey/*, .kit/monkey-test/*) without overwriting unmanaged files unless forced. --install triages and installs a pinned @playwright/test (no install scripts) and downloads Chromium",
  "monkey-test run": "Run the security pack plus desktop/mobile role crawl and sandbox money flow",
  "monkey-test desktop":
    "Drive the real desktop app (Tauri, Electron) through a debug-only eval hook on a temporary data folder: seeded random clicks, and long operations interrupted by close-window, quit, kill, reload, or restart, with data, restart, and lost-work checks after each",
  "skill test":
    "Module-discipline linter for a SKILL.md: contract shape within the agentskills.io specification limits (the SKILL.md format Claude Code, Codex and other harnesses share: name 1-64 lowercase alphanumerics and hyphens matching its folder, description 1-1024 characters, compatibility 1-500), trigger and sibling collision, the tools allowed-tools pre-approves and disallowed-tools removes, CI regression drift. --runtime audits recorded runs for scope adherence from the transcript index (zero-LLM)",
  "standards freeze": "Snapshot only the standards dimensions into .kit-baseline.json",
  "standards ledger":
    "Each raise and lowering of a frozen value in .kit-baseline.json, per key, with commit, date and PR, read from git log (read-only; --json)",
  "secrets vault-migrate": "Cross-vault key transfer (1Password → Infisical, etc.)",
  "secrets list":
    "List key names by backend with expiry/rotation metadata; never values (--backend, --json)",
  "secrets rollout":
    "Review patch exposure across servers, cloud and CI. Use start, plan ID, verify ID or close ID with --path FILE for reports.",
  "secrets incident":
    "Vendor incident: rotation plan per key + evidence plan (the store's own access-record query per key, printed only; --since <ISO>) + keyed-hash snapshot; --verify reports changed/unchanged/unresolvable",
  "secrets validate":
    "Verify every declared key resolves in vault. --auto pulls from .env.template",
  "env list": "List configured environments ([env.<name>])",
  "env diff":
    "Drift report between two .env* files (values shown as sha256:8 prefixes — never plaintext)",
  "mcp status": "Alias for kit mcp list",
  "mcp auth": "Show OAuth-flow guidance for vendor",
  "mcp set-token": "Headless / paste-token install",
  "mcp clear": "Remove stored token",
  "mcp callback":
    "Deliver a pasted OAuth callback address to the loopback listener on this machine (--for <authorization URL> checks it belongs to the sign-in); run it yourself, the gates refuse it from an agent",
  "mcp web":
    "Interactive ChatGPT-web setup through OpenAI Secure MCP Tunnel; keeps kit private and uses its existing stdio server",
  "hooks install": "Install hooks declared in [hooks]",
  "hooks check": "Report whether the git hooks kit manages are installed and intact",
  "hooks gates":
    "For a repository's SessionStart hook: wire the PreToolUse gates (gate-bash, gate-env) in a kit-managed checkout that has none; one plain line or nothing, always exits 0",
  "hooks context":
    "For an agent session-start hook: one plain line when a declared git hook does not run here, nothing otherwise; always exits 0",
  "security advisories":
    "Dependency advisories from the repo's own package manager, split into new debt, known debt, and baseline entries that no longer apply. --accept freezes the current set in .kit/advisories.json (and prunes it)",
  "security scan-artifact":
    "Ingestion gate for an untrusted file/tree: byte-level malware scan via the ClamAV delegate. malicious fails and an unverifiable gap fails (no scanner / scan error is never a pass)",
  "upstream check":
    "Latest versions and release notes of the services this project uses (npm + GitHub releases), compared with the installed version: what upgrade is due. Also which package files Dependabot or Renovate covers, which nobody covers, and their open pull requests",
  "triage npm":
    "Evaluate npm package: registry metadata (deprecation, age, maintainers, license, install scripts)",
  "triage pip": "PyPI evaluation",
  "triage gem": "RubyGems release: OSV malicious records, cooling, age; install-time code not read",
  "triage cargo":
    "crates.io release: cooling, yanked versions, OSV malicious records, owners; build-time code not read",
  "triage go":
    "Go module release on the module proxy: cooling, OSV malicious records; module source not read",
  "triage docker": "Docker image: CVE + sandbox",
  "triage repo": "GitHub repo evaluation",
  "triage clone":
    "Before an editor or agent opens a cloned tree: list each auto-run surface (hooks, MCP servers, folder-open tasks, always-on rules, Aider commands, unpinned third-party workflow actions) with its harness, trigger, command and the repo file it runs with that file's size; warn on one file behind several launchers, a run-on-open file of 1 MB or more, and a recent commit that reuses its parent's message and author date. Offline, runs nothing; --json; exit 1 on a warning",
  "triage skill": "Claude Code / agent skill evaluation",
  "triage all": "Auto-detect + run all checks",
  "triage tools": "List installed security tools",
  "triage check-deps": "Pre-commit gate: fail if staged deps lack triage entries",
  "triage check-skills": "Pre-commit gate: fail if staged skills lack a --deep triage entry",
  "triage instructions":
    "Read agent instruction files (CLAUDE.md, AGENTS.md, SKILL.md …) for planted attacks, before an agent does",
  "triage prompt":
    "Read a pasted install prompt (argument or stdin) for planted attacks, the URLs and hosts it names and repos it clones, and list what it asks the agent to install, hook or write (facts, not scored); --json; fetches nothing",
  "triage pkg":
    "Check a macOS installer package: checksum, publisher Team ID, notarization. Does not install it",
  "triage release":
    "A prebuilt release archive or binary before it is extracted, run or put on PATH: checksum, signature (minisign or cosign with your key), GitHub release age and repository, archive members. Records a release receipt in .kit-triage.jsonl. Never runs the file",
  "triage review":
    "Re-check every PASS in .kit-triage.jsonl against today's evidence (OSV MAL- records; npm unpublished or deprecated, PyPI yanked, GitHub release deleted): false-pass, missed-known, withdrawn-date-unknown (no date to place; left out of the rate), clean or unverifiable, with both dates. --enforce fails on any false-pass, missed-known or withdrawn-date-unknown; --since <date>; --json",
  "triage brew":
    "Homebrew formula or cask: resolves the upstream repository, then scores it as kit triage repo does",
  "triage mcp":
    "MCP server metadata: reads the tool definitions, the server instructions, prompts, resources, resource templates and MCP skills for poisoning and pins them against drift. kit triage mcp <server> --tools <file> [--init <initialize.json>]; prompts, resources, resourceTemplates and skills keys in the tools file",
  "triage model":
    "An untrusted AI artifact (model weights or a dataset) before you load it; --scan-bytes adds a byte-level malware scan through a local ClamAV",
  "triage plugin":
    "kitPlugins: npm supply-chain checks and a manifest-poisoning scan; every declared plugin when no name is given",
  "triage vault-config":
    "The secret-backend selection (.kit.toml secrets.store and each key's source); never reads a secret value",
  "plugin search": "Search plugin marketplace",
  "plugin install": "Install an official plugin",
  "plugin uninstall": "Remove an official package and adapter registration",
  "plugin list": "Show project packages and stale adapter registrations",
  "plugin info": "Plugin metadata",
  "plugin scaffold": "Generate a new plugin skeleton",
  "governance status": "Inspect access configuration, budget usage, revocation, and agent identity",
  "rig plan":
    "Validate rig.toml, print its input id and what to run outside kit for every defect and control",
  "rig ingest":
    "Store a reviewer's findings (JSONL) under the input id; a malformed row is reported by line, --strict refuses the file",
  "rig adjudicate":
    "Decide caught, missed and false positives from file and line alone, sign a receipt, keep it write-once under results/ and copy it to result.json",
  "rig report":
    "Recall and spread per config for tune and holdout, control false-positive rate, comparisons, ADR-0007's three limits, and every kept adjudication with each outcome a later one changed",
  "rig plant":
    "Turn a past fix into a planted defect: reverse it onto the pinned commit in a throwaway index, write the patch, print the [[defect]] block; refused when the reverse does not apply cleanly",
  "services add":
    "Register a service you started (--kind supabase|compose|container|pid|port --ref <ref>), with a lease (--ttl, default 4h) and your agent session as owner",
  "services ls":
    "Registry merged with live probes (running / dead / expired / unknown), plus running docker workloads nobody registered, with age and memory (--json)",
  "services renew": "Extend your lease (--ttl); only the owner, unless --force",
  "services stop":
    "Stop it, verify it is gone, drop the entry; refused for a non-owner while the lease runs (--force overrides)",
  "services prune": "Drop entries whose service no longer runs",
  "services ask": "Ask the owner to stop it (--message); the owner sees it on its next prompt",
  "services keep":
    "Owner's answer to a stop request: still needed; renews the lease and clears the request",
  "services release": "Owner's answer to a stop request: stop it now, verified",
  "decisions add":
    "Record one choice the run made where the spec was silent. kit never writes the content — that is model work — it provides the form and refuses a malformed entry",
  "decisions list":
    "What this run recorded, plus any line that cannot be read (a ledger that hides its unreadable lines lies by omission)",
  "decisions verify": "The gate's verdict on its own exit code — the same function kit check calls",
  "tools list":
    "Inventory the CLIs on this machine: resolved path, the installer that owns it (measured from the path, never assumed), installed version, and — with --latest — how far behind each one is",
  "tools pin":
    "Pin the vault, cloud and deploy CLIs kit hands secrets or credentials through (op, infisical, bw, doppler, vault, aws, gcloud, az, gh, eas, dotenvx, vercel, supabase, fly, flyctl, railway, wrangler, stripe) by realpath, sha256 and version in .kit/cli-lock.json; kit then refuses to run one that changed. --accept <tool> re-trusts a change (audited)",
  "memory keygen":
    "X25519 recipient keypair: ephemeral sessions push encrypted with NO secret; only holders of the private key decrypt",
  "memory push":
    "Sync the store to your PRIVATE remote; blobs are always encrypted (passphrase or recipient key)",
  "memory pull":
    "Sync the store from your PRIVATE remote; blobs are always encrypted (passphrase or recipient key)",
  "mcp list": "Show declared MCPs + auth status",
  "memory status": "Alias for kit memory stats",
  "memory learn": "Surface recurring instructions you keep re-typing: candidates for a memory rule",
  "memory verify":
    "Verify the shared tier's signatures (trusted / bad-sig / untrusted / unsigned); exit 1 on a bad signature",
  "memory export": "Render the curated shared tier as an Obsidian vault (--obsidian <dir>)",
  "memory forget-message":
    "Verified-forget one memory row by uuid and prove it is gone (row, FTS index, tombstone)",
};
